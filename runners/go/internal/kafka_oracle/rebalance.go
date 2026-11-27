package kafka_oracle

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/twmb/franz-go/pkg/kgo"
)

type groupAssignment struct {
	Member     string  `json:"member"`
	Generation int32   `json:"generation"`
	Partitions []int32 `json:"partitions"`
}

type assignmentTracker struct {
	mu         sync.Mutex
	member     string
	generation int32
	stable     bool
	owned      map[string]map[int32]bool
}

func (a *assignmentTracker) assigned(_ context.Context, client *kgo.Client, partitions map[string][]int32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.owned == nil {
		a.owned = make(map[string]map[int32]bool)
	}
	// Cooperative callbacks contain only changes to the current assignment.
	for topic, added := range partitions {
		if a.owned[topic] == nil {
			a.owned[topic] = make(map[int32]bool)
		}
		for _, p := range added {
			a.owned[topic][p] = true
		}
	}
	a.member, a.generation = client.GroupMetadata()
	a.stable = true
}

func (a *assignmentTracker) revoked(_ context.Context, _ *kgo.Client, partitions map[string][]int32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for topic, revoked := range partitions {
		for _, p := range revoked {
			delete(a.owned[topic], p)
		}
	}
	a.stable = false
}

func (a *assignmentTracker) snapshot(client *kgo.Client, topic string) (groupAssignment, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	member, generation := client.GroupMetadata()
	if !a.stable || member == "" || member != a.member || generation != a.generation {
		return groupAssignment{}, false
	}
	return groupAssignment{member, generation, slices.Sorted(maps.Keys(a.owned[topic]))}, true
}

type rebalanceSignal struct {
	Run        string          `json:"run"`
	Peer       string          `json:"peer,omitempty"`
	Topic      string          `json:"topic"`
	Group      string          `json:"group"`
	Assignment groupAssignment `json:"assignment"`
	Commits    map[int32]int64 `json:"commits,omitempty"`
}

type rebalanceBarrier struct {
	path, topic, group, run, peer string
}

func (b rebalanceBarrier) write(phase string, assignment groupAssignment, commits map[int32]int64) error {
	return contract.WriteJSON(b.path+"."+phase+".json", rebalanceSignal{
		Run: b.run, Peer: b.peer, Topic: b.topic, Group: b.group, Assignment: assignment, Commits: commits,
	})
}

func (b rebalanceBarrier) read(phase string) (rebalanceSignal, bool, error) {
	var signal rebalanceSignal
	data, err := os.ReadFile(b.path + "." + phase + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return signal, false, nil
	}
	if err != nil {
		return signal, false, err
	}
	if err := json.Unmarshal(data, &signal); err != nil {
		return signal, false, err
	}
	matches := signal.Topic == b.topic && signal.Group == b.group &&
		signal.Run != "" && (b.run == "" || signal.Run == b.run)
	return signal, matches, nil
}

func waitForRebalance(ctx context.Context, phase string, ready func() (bool, error)) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ok, err := ready(); err != nil || ok {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Kafka rebalance %s: %w", phase, ctx.Err())
		case <-ticker.C:
		}
	}
}

func exclusiveAssignment(all []int32, first, second groupAssignment) bool {
	if first.Member == "" || second.Member == "" || first.Member == second.Member ||
		first.Generation != second.Generation {
		return false
	}
	// A sorted union equals the initial assignment only if every partition
	// has exactly one owner and no partition has been omitted.
	union := make([]int32, 0, len(first.Partitions)+len(second.Partitions))
	union = append(union, first.Partitions...)
	union = append(union, second.Partitions...)
	slices.Sort(union)
	return slices.Equal(all, union)
}

func (s *Session) rebalance(ctx context.Context, topic string, step contract.Step) (contract.Value, error) {
	if s.assignments == nil || s.group == "" || step.BarrierFile == "" || step.ExpectedMinRecords < 0 {
		return nil, contract.Failure(contract.ProtocolViolation, "Kafka rebalance requires a consumer group, barrier file and nonnegative record count")
	}
	barrier := rebalanceBarrier{path: step.BarrierFile, topic: topic, group: s.group}
	count := max(1, step.ExpectedMinRecords)
	var records []*kgo.Record
	var err error
	switch step.Role {
	case "first", "incumbent":
		records, err = s.rebalanceFirst(ctx, barrier, count)
	case "second", "challenger":
		records, err = s.rebalanceSecond(ctx, barrier, count)
	default:
		return nil, contract.Failure(contract.ProtocolViolation, "Kafka rebalance role must be first or second")
	}
	if err != nil {
		return nil, err
	}
	return encodeRecords(records), nil
}

func (s *Session) rebalanceFirst(ctx context.Context, barrier rebalanceBarrier, count int) ([]*kgo.Record, error) {
	all, err := s.topicPartitions(ctx, barrier.topic)
	if err != nil {
		return nil, err
	}
	s.client.AddConsumeTopics(barrier.topic)
	var initial groupAssignment
	err = waitForRebalance(ctx, "initial assignment", func() (bool, error) {
		var stable bool
		initial, stable = s.assignments.snapshot(s.client, barrier.topic)
		return stable && slices.Equal(initial.Partitions, all), nil
	})
	if err != nil {
		return nil, err
	}
	records, err := s.pollRebalanceRecords(ctx, barrier.topic, initial, count, nil)
	if err != nil {
		return nil, err
	}
	if err := s.client.CommitRecords(ctx, records...); err != nil {
		return nil, err
	}
	commits := make(map[int32]int64)
	for _, r := range records {
		commits[r.Partition] = max(commits[r.Partition], r.Offset+1)
	}
	// Each process contributes a fresh nonce. Reusing a barrier path cannot
	// make a worker mistake an earlier run's signals for its current peer.
	readyBarrier := barrier
	barrier.run = rand.Text()
	var overlap, published groupAssignment
	err = waitForRebalance(ctx, "two-member assignment", func() (bool, error) {
		ready, ok, err := readyBarrier.read("ready")
		if err != nil || !ok {
			return false, err
		}
		if ready.Run != barrier.peer {
			barrier.peer = ready.Run
			if err := barrier.write("initial", initial, commits); err != nil {
				return false, err
			}
		}
		var stable bool
		overlap, stable = s.assignments.snapshot(s.client, barrier.topic)
		if !stable || overlap.Generation <= initial.Generation {
			return false, nil
		}
		if overlap.Generation != published.Generation {
			if err := barrier.write("first", overlap, nil); err != nil {
				return false, err
			}
			published = overlap
		}
		second, ok, err := barrier.read("second")
		return ok && second.Peer == barrier.peer && exclusiveAssignment(all, overlap, second.Assignment), err
	})
	if err != nil {
		return nil, err
	}
	if err := s.client.LeaveGroupContext(ctx); err != nil {
		return nil, err
	}
	return records, barrier.write("left", overlap, nil)
}

func (s *Session) rebalanceSecond(ctx context.Context, barrier rebalanceBarrier, count int) ([]*kgo.Record, error) {
	readyBarrier := barrier
	readyBarrier.run = rand.Text()
	if err := readyBarrier.write("ready", groupAssignment{}, nil); err != nil {
		return nil, err
	}
	barrier.peer = readyBarrier.run
	var initial rebalanceSignal
	if err := waitForRebalance(ctx, "first member commit", func() (bool, error) {
		var ok bool
		var err error
		initial, ok, err = barrier.read("initial")
		return ok && initial.Peer == barrier.peer, err
	}); err != nil {
		return nil, err
	}
	barrier.run = initial.Run
	s.client.AddConsumeTopics(barrier.topic)
	var overlap groupAssignment
	if err := waitForRebalance(ctx, "exclusive partition ownership", func() (bool, error) {
		var stable bool
		overlap, stable = s.assignments.snapshot(s.client, barrier.topic)
		if !stable || overlap.Generation <= initial.Assignment.Generation {
			return false, nil
		}
		first, ok, err := barrier.read("first")
		return ok && exclusiveAssignment(initial.Assignment.Partitions, first.Assignment, overlap), err
	}); err != nil {
		return nil, err
	}
	if err := barrier.write("second", overlap, nil); err != nil {
		return nil, err
	}
	var successor groupAssignment
	if err := waitForRebalance(ctx, "successor assignment", func() (bool, error) {
		left, ok, err := barrier.read("left")
		if err != nil || !ok {
			return false, err
		}
		var stable bool
		successor, stable = s.assignments.snapshot(s.client, barrier.topic)
		return stable && successor.Generation > left.Assignment.Generation &&
			slices.Equal(successor.Partitions, initial.Assignment.Partitions), nil
	}); err != nil {
		return nil, err
	}
	records, err := s.pollRebalanceRecords(ctx, barrier.topic, successor, count, initial.Commits)
	if err != nil {
		return nil, err
	}
	// This client has made no commits yet. Its offsets came from the
	// coordinator when joining/receiving the new assignment.
	stored := s.client.CommittedOffsets()[barrier.topic]
	for p, expected := range initial.Commits {
		if actual, ok := stored[p]; !ok || actual.Offset != expected {
			return nil, contract.Failure(contract.ProtocolViolation, fmt.Sprintf(
				"Kafka partition %d did not retain committed offset %d", p, expected))
		}
	}
	if err := s.client.CommitRecords(ctx, records...); err != nil {
		return nil, err
	}
	return records, barrier.write("resumed", successor, initial.Commits)
}

func (s *Session) pollRebalanceRecords(ctx context.Context, topic string, owner groupAssignment, count int, commits map[int32]int64) ([]*kgo.Record, error) {
	var records []*kgo.Record
	last := make(map[int32]int64)
	provedResume := len(commits) == 0
	for len(records) < count || !provedResume {
		fetches := s.client.PollRecords(ctx, max(1, count-len(records)))
		if err := fetches.Err(); err != nil {
			return nil, fmt.Errorf("Kafka rebalance polling %s: %w", topic, err)
		}
		current, stable := s.assignments.snapshot(s.client, topic)
		if !stable || owner.Generation != current.Generation || owner.Member != current.Member {
			return nil, contract.Failure(contract.ProtocolViolation, "Kafka partition assignment changed while verifying records")
		}
		for _, record := range fetches.Records() {
			p := record.Partition
			if record.Topic != topic || !slices.Contains(owner.Partitions, p) {
				return nil, contract.Failure(contract.ProtocolViolation, "Kafka returned a record outside the member's assignment")
			}
			if prev, seen := last[p]; seen {
				if record.Offset <= prev {
					return nil, contract.Failure(contract.ProtocolViolation, "Kafka replayed a record during rebalance")
				}
			} else if expected, ok := commits[p]; ok {
				if record.Offset != expected {
					return nil, contract.Failure(contract.ProtocolViolation, fmt.Sprintf(
						"Kafka partition %d resumed at %d, expected committed offset %d", p, record.Offset, expected))
				}
				provedResume = true
			}
			last[p] = record.Offset
			records = append(records, record)
		}
	}
	return records, nil
}

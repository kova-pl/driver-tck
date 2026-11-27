package kafka_oracle

import (
	"bytes"
	"sync/atomic"

	"github.com/jihuayu/keel-driver-tck/runners/go/internal/contract"
	"github.com/twmb/franz-go/pkg/kgo"
)

func compressionCodecs(name string) ([]kgo.CompressionCodec, error) {
	switch name {
	case "":
		return []kgo.CompressionCodec{kgo.SnappyCompression(), kgo.NoCompression()}, nil
	case "none":
		return []kgo.CompressionCodec{kgo.NoCompression()}, nil
	case "gzip":
		return []kgo.CompressionCodec{kgo.GzipCompression()}, nil
	case "snappy":
		return []kgo.CompressionCodec{kgo.SnappyCompression()}, nil
	case "lz4":
		return []kgo.CompressionCodec{kgo.Lz4Compression()}, nil
	case "zstd":
		return []kgo.CompressionCodec{kgo.ZstdCompression()}, nil
	default:
		return nil, contract.Failure(contract.ProtocolViolation, "invalid Kafka compression codec")
	}
}

type batchCompressor struct {
	compressors map[string]kgo.Compressor
	current     atomic.Pointer[string]
}

func (c *batchCompressor) Compress(dst *bytes.Buffer, src []byte, flags ...kgo.CompressFlag) ([]byte, kgo.CompressionCodecType) {
	if compressor := c.compressors[*c.current.Load()]; compressor != nil {
		return compressor.Compress(dst, src, flags...)
	}
	return src, kgo.CodecNone
}

func (s *Session) compressionOption() (kgo.Opt, error) {
	if len(s.compressions) == 0 {
		return nil, nil
	}
	c := &batchCompressor{compressors: make(map[string]kgo.Compressor, len(s.compressions))}
	for name := range s.compressions {
		codecs, err := compressionCodecs(name)
		if err != nil {
			return nil, err
		}
		if len(s.compressions) == 1 {
			return kgo.ProducerBatchCompression(codecs...), nil
		}
		compressor, err := kgo.DefaultCompressor(codecs...)
		if err != nil {
			return nil, err
		}
		c.compressors[name] = compressor
	}
	// ProduceSync waits for every record before another step can select a
	// codec. Keep the same producer and its idempotence state across steps.
	defaultCompression := ""
	c.current.Store(&defaultCompression)
	s.compressor = c
	return kgo.WithCompressor(c), nil
}

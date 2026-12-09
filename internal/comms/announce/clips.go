package announce

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"

	"github.com/rs/zerolog"

	"github.com/openmanet/openmanetd/internal/comms/audiopool"
	"github.com/openmanet/openmanetd/internal/comms/codec"
)

// Each clip is raw concatenated 11-byte IMBE codewords, one per 20 ms.
//
//go:embed clips/*.imbe
var clipFS embed.FS

// maxClipChannel bounds the clip scan; matches the 32 reserved channels.
const maxClipChannel = 32

// decodeClips decodes every embedded tg_NN.imbe into FrameSize int16
// frames. Runs once at comms start. A fresh decoder per clip keeps
// vocoder state from bleeding between clips. Missing files simply end
// that channel's entry (log and skip at Announce time).
func decodeClips(log zerolog.Logger, helperPath string) (map[int][][]int16, error) {
	clips := make(map[int][][]int16, 5)

	for ch := 1; ch <= maxClipChannel; ch++ {
		data, err := clipFS.ReadFile(fmt.Sprintf("clips/tg_%02d.imbe", ch))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}

			return nil, fmt.Errorf("announce: read clip %d: %w", ch, err)
		}

		if len(data) == 0 || len(data)%codec.IMBEFrameBytes != 0 {
			return nil, fmt.Errorf("announce: clip %d: %d bytes is not whole IMBE frames", ch, len(data))
		}

		frames, err := decodeClip(data, helperPath)
		if err != nil {
			return nil, fmt.Errorf("announce: clip %d: %w", ch, err)
		}

		clips[ch] = frames

		log.Debug().Int("channel", ch).Int("frames", len(frames)).Msg("announce: clip decoded")
	}

	if len(clips) == 0 {
		return nil, errors.New("announce: no clips embedded")
	}

	return clips, nil
}

func decodeClip(data []byte, helperPath string) ([][]int16, error) {
	dec, err := codec.NewIMBEDecoder(helperPath, "")
	if err != nil {
		return nil, fmt.Errorf("decoder: %w", err)
	}

	defer func() { _ = dec.Close() }()

	frames := make([][]int16, 0, len(data)/codec.IMBEFrameBytes)

	for off := 0; off < len(data); off += codec.IMBEFrameBytes {
		buf := make([]int16, audiopool.FrameSize)

		if _, err := dec.DecodeS16(data[off:off+codec.IMBEFrameBytes], buf); err != nil {
			return nil, fmt.Errorf("frame %d: %w", off/codec.IMBEFrameBytes, err)
		}

		frames = append(frames, buf)
	}

	return frames, nil
}

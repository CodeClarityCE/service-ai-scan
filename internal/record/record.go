// Package record writes and verifies scan records: a header plus a hash-chained JSONL event log.
package record

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Format is the record format id written in every header.
const Format = "codeclarity-ai-scan-record/1"

const (
	headerFile = "scan.json"
	eventsFile = "events.jsonl"
	headFile   = "events.head"
)

// Event is one line of events.jsonl.
type Event struct {
	Seq      int             `json:"seq"`
	Type     string          `json:"type"`
	Time     time.Time       `json:"time"`
	PrevHash string          `json:"prevHash"`
	Data     json.RawMessage `json:"data"`
}

// Writer appends events to a record. It is not safe for concurrent use: a scan runs one step at a time.
type Writer struct {
	dir      string
	seq      int
	prevHash string
	now      func() time.Time
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Create writes the header of a new record in dir, which must not exist yet.
func Create(dir string, header map[string]any, now func() time.Time) (*Writer, error) {
	header["format"] = Format
	text, err := json.MarshalIndent(header, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode header: %w", err)
	}
	text = append(text, '\n')
	if err := os.MkdirAll(filepath.Dir(dir), dirMode); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, dirMode); err != nil {
		return nil, fmt.Errorf("create record folder: %w", err)
	}
	err = inRoot(dir, func(root *os.Root) error {
		return errors.Join(writeNew(root, headerFile, text), writeNew(root, eventsFile, nil))
	})
	if err != nil {
		return nil, err
	}
	w := &Writer{dir: dir, prevHash: sum(text), now: now}
	if err := w.writeHead(); err != nil {
		return nil, err
	}
	return w, nil
}

// Open resumes appending to an existing record after checking its chain.
// A torn last line, left by a crash mid-append, is cut off first.
func Open(dir string, now func() time.Time) (*Writer, error) {
	if err := repairTail(dir); err != nil {
		return nil, err
	}
	rec, err := Read(dir)
	if err != nil {
		return nil, err
	}
	return &Writer{dir: dir, seq: len(rec.Events), prevHash: rec.headHash, now: now}, nil
}

// Events is how many events the record holds.
func (w *Writer) Events() int { return w.seq }

// Dir is the record's folder.
func (w *Writer) Dir() string { return w.dir }

// Append adds one event and moves the head.
func (w *Writer) Append(eventType string, data any) (Event, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return Event{}, fmt.Errorf("encode %s event: %w", eventType, err)
	}
	ev := Event{Seq: w.seq, Type: eventType, Time: w.now().UTC(), PrevHash: w.prevHash, Data: raw}
	line, err := json.Marshal(ev)
	if err != nil {
		return Event{}, err
	}
	err = inRoot(w.dir, func(root *os.Root) error {
		f, err := root.OpenFile(eventsFile, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, werr := f.Write(append(line, '\n'))
		return errors.Join(werr, f.Sync(), f.Close())
	})
	if err != nil {
		return Event{}, fmt.Errorf("append event: %w", err)
	}
	w.prevHash = sum(line)
	w.seq++
	return ev, w.writeHead()
}

func (w *Writer) writeHead() error {
	return inRoot(w.dir, func(root *os.Root) error {
		tmp := headFile + ".tmp"
		if err := root.WriteFile(tmp, []byte(w.prevHash+"\n"), fileMode); err != nil {
			return err
		}
		return root.Rename(tmp, headFile)
	})
}

// Records hold source code and only this worker reads them.
const (
	dirMode  = 0o700
	fileMode = 0o600
)

// inRoot runs fn with dir opened as a root, so no file name can leave it.
func inRoot(dir string, fn func(*os.Root) error) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	return errors.Join(fn(root), root.Close())
}

func writeNew(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Close())
}

// Record is a read and verified record.
type Record struct {
	Header   map[string]any
	Events   []Event
	headHash string
}

// Read loads a record and checks its chain; the error names the first event that does not match.
func Read(dir string) (*Record, error) {
	var rec *Record
	err := inRoot(dir, func(root *os.Root) error {
		var err error
		rec, err = read(root)
		return err
	})
	return rec, err
}

func read(root *os.Root) (*Record, error) {
	headerText, err := root.ReadFile(headerFile)
	if err != nil {
		return nil, err
	}
	var header map[string]any
	if err := json.Unmarshal(headerText, &header); err != nil {
		return nil, fmt.Errorf("header is not valid JSON: %w", err)
	}
	if header["format"] != Format {
		return nil, fmt.Errorf("unknown record format %v", header["format"])
	}
	f, err := root.Open(eventsFile)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	rec := &Record{Header: header}
	prev, prevName := sum(headerText), headerFile
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 256<<20)
	for i := 0; sc.Scan(); i++ {
		line := sc.Bytes()
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("hash chain broken: event %d is not valid JSON", i)
		}
		if ev.PrevHash != prev || ev.Seq != i {
			return nil, fmt.Errorf("hash chain broken: %s does not match the hash in event %d (%s)", prevName, i, ev.Type)
		}
		rec.Events = append(rec.Events, ev)
		prev, prevName = sum(line), fmt.Sprintf("event %d (%s)", i, ev.Type)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	head, err := root.ReadFile(headFile)
	if err != nil {
		return nil, fmt.Errorf("hash chain unanchored: %w", err)
	}
	if strings.TrimSpace(string(head)) != prev {
		return nil, fmt.Errorf("hash chain broken: %s does not match %s", prevName, headFile)
	}
	rec.headHash = prev
	return rec, nil
}

// repairTail cuts an unterminated last line, then moves the head forward one event if a crash
// fell between an append and its head write. Any other mismatch is left for Read to report.
func repairTail(dir string) error {
	return inRoot(dir, func(root *os.Root) error {
		data, err := root.ReadFile(eventsFile)
		if err != nil {
			return err
		}
		if n := len(data); n > 0 && data[n-1] != '\n' {
			data = data[:bytes.LastIndexByte(data, '\n')+1]
			f, err := root.OpenFile(eventsFile, os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			if err := errors.Join(f.Truncate(int64(len(data))), f.Close()); err != nil {
				return err
			}
		}
		lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
		if len(data) == 0 {
			return nil
		}
		head, err := root.ReadFile(headFile)
		if err != nil {
			return err
		}
		last := sum(lines[len(lines)-1])
		var before string
		if len(lines) > 1 {
			before = sum(lines[len(lines)-2])
		} else {
			headerText, err := root.ReadFile(headerFile)
			if err != nil {
				return err
			}
			before = sum(headerText)
		}
		if strings.TrimSpace(string(head)) == before {
			return root.WriteFile(headFile, []byte(last+"\n"), fileMode)
		}
		return nil
	})
}

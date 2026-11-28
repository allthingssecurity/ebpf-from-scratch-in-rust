// Loads the shared C kernel half (compiled and embedded by bpf2go) with
// cilium/ebpf and prints one line per exec. Usage: execsnoop-go [SECONDS]
package main

//go:generate go tool bpf2go execsnoop ../bpf/execsnoop.bpf.c -- -I../bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// struct event from execsnoop.h
type event struct {
	Pid      uint32
	Comm     [16]byte
	Filename [128]byte
}

func main() {
	secs := 10
	if len(os.Args) > 1 {
		secs, _ = strconv.Atoi(os.Args[1])
	}
	var objs execsnoopObjects
	if err := loadExecsnoopObjects(&objs, nil); err != nil {
		log.Fatal(err)
	}
	defer objs.Close()
	tp, err := link.Tracepoint("sched", "sched_process_exec",
		objs.HandleExec, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer tp.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatal(err)
	}
	defer rd.Close()
	rd.SetDeadline(time.Now().Add(time.Duration(secs) * time.Second))
	fmt.Printf("%-7s %-16s %s\n", "PID", "COMM", "FILENAME")
	for {
		// Blocks in epoll until a record or the deadline.
		rec, err := rd.Read()
		if err != nil {
			break
		}
		var e event
		r := bytes.NewReader(rec.RawSample)
		binary.Read(r, binary.LittleEndian, &e)
		comm, file := cstr(e.Comm[:]), cstr(e.Filename[:])
		fmt.Printf("%-7d %-16s %s\n", e.Pid, comm, file)
	}
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

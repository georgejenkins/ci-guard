// Command spare makes three requests at once to each of many hosts, each time as
// a new client, as go get does. GitHub Pages answers for every name below
// github.io, so each host is new to the gateway.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

func main() {
	hosts, _ := strconv.Atoi(os.Args[1])
	failed := 0
	for i := range hosts {
		c := &http.Client{Timeout: 15 * time.Second, Transport: http.DefaultTransport.(*http.Transport).Clone()}
		var wg sync.WaitGroup
		var mu sync.Mutex
		for j := range 3 {
			wg.Go(func() {
				res, err := c.Get(fmt.Sprintf("https://ci-guard-check-%s-%d.github.io/%d", os.Args[2], i, j))
				if err != nil {
					mu.Lock()
					failed++
					mu.Unlock()
					return
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
			})
		}
		wg.Wait()
		c.CloseIdleConnections()
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Println("hosts", hosts, "failed requests", failed)
}

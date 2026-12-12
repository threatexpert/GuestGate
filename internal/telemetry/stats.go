package telemetry

import (
	"guestgate/internal/dnsrelay"
	"time"
)

type SessionStats struct {
	AppEndpoint                 string
	TCPConnections, UDPControls int
	Server, DNS, LocalTCPError  string
	Health                      dnsrelay.Health
	IPv6                        string
	Probing                     bool
	UpBytes, DownBytes          uint64
	UpRate, DownRate            uint64
}

type Sample struct {
	At       time.Time
	up, down uint64
}

func (s *SessionStats) Sample(previous *Sample, now time.Time, up, down uint64) {
	s.UpBytes, s.DownBytes = up, down
	if elapsed := now.Sub(previous.At).Seconds(); elapsed > 0 {
		s.UpRate = uint64(float64(up-previous.up) / elapsed)
		s.DownRate = uint64(float64(down-previous.down) / elapsed)
	}
	*previous = Sample{now, up, down}
}

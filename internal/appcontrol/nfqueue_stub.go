//go:build !linux

package appcontrol

import "context"

type stubNFQueueWorker struct {
	queueNum uint16
}

func newPlatformNFQueueWorker(queueNum uint16, _ *PacketProcessor) NFQueueWorker {
	return &stubNFQueueWorker{queueNum: queueNum}
}

func (s *stubNFQueueWorker) Start(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (s *stubNFQueueWorker) Stats() NFQueueStats {
	return NFQueueStats{
		QueueNum: s.queueNum,
		Running:  false,
	}
}

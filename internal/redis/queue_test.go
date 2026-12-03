package redis

import (
	"context"
	"testing"
	"time"
)

func TestDequeueAnalysisReturnsNilWhenQueueIsEmpty(t *testing.T) {
	client, _ := newTestClient(t)
	defer client.Close()

	job, err := client.DequeueAnalysis(context.Background(), 20*time.Millisecond)
	if err != nil {
		t.Fatalf("cola vacía tratada como error: %v", err)
	}
	if job != nil {
		t.Fatalf("se devolvió un trabajo inexistente: %+v", job)
	}
}

func TestDequeueAnalysisConsumesQueuedJob(t *testing.T) {
	client, _ := newTestClient(t)
	defer client.Close()
	ctx := context.Background()
	want := AnalysisJob{ID: "scan-1", OwnerID: "user-1", Provider: "leakcheck", Target: "user@example.com"}

	if err := client.EnqueueAnalysis(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := client.DequeueAnalysis(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != want.ID || got.Target != want.Target {
		t.Fatalf("trabajo incorrecto: %+v", got)
	}
	if length, err := client.QueueLength(ctx); err != nil || length != 0 {
		t.Fatalf("la cola debería estar vacía: length=%d err=%v", length, err)
	}
}

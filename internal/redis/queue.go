package redis

import (
	"context"
	"encoding/json"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

const analysisQueueKey = "cyberpulse:analysis:jobs"

type AnalysisJob struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"owner_id"`
	Provider    string    `json:"provider"`
	Target      string    `json:"target"`
	RequestedBy string    `json:"requested_by"`
	QueuedAt    time.Time `json:"queued_at"`
}

func (c *Client) EnqueueAnalysis(ctx context.Context, job AnalysisJob) error {
	raw, err := json.Marshal(job)
	if err != nil {
		return err
	}
	return c.rdb.LPush(ctx, analysisQueueKey, raw).Err()
}

func (c *Client) DequeueAnalysis(ctx context.Context, timeout time.Duration) (*AnalysisJob, error) {
	result, err := c.rdb.BRPop(ctx, timeout, analysisQueueKey).Result()
	if err == goredis.Nil {
		// No hay trabajos en la cola: es un estado normal, no un error.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(result) < 2 {
		return nil, nil
	}
	job := &AnalysisJob{}
	if err := json.Unmarshal([]byte(result[1]), job); err != nil {
		return nil, err
	}
	return job, nil
}

func (c *Client) QueueLength(ctx context.Context) (int64, error) {
	return c.rdb.LLen(ctx, analysisQueueKey).Result()
}

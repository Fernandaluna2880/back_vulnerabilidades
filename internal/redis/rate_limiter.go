package redis

import (
	"context"
	"time"
)

const rateLimitScript = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return current
`

func (c *Client) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	current, err := c.rdb.Eval(ctx, rateLimitScript, []string{"ratelimit:" + key}, int64(window/time.Millisecond)).Int64()
	if err != nil {
		return true, 0, err
	}
	remaining := limit - int(current)
	if remaining < 0 {
		remaining = 0
	}
	return current <= int64(limit), remaining, nil
}

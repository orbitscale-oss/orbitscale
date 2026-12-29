package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/redact"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func webhookLoop(ctx context.Context, st *store.Store, log *slog.Logger, allowPrivate bool) {
	client := safehttp.New(safehttp.Options{Timeout: 15 * time.Second, AllowPrivate: allowPrivate})
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deliverWebhooks(ctx, st, client, log)
		}
	}
}

func deliverWebhooks(ctx context.Context, st *store.Store, client *http.Client, log *slog.Logger) {
	deliveries, err := st.ClaimWebhookDeliveries(ctx, 20)
	if err != nil {
		log.Warn("webhook claim failed", "error", err)
		return
	}
	for _, d := range deliveries {
		payload := map[string]any{"delivery_id": d.ID, "event": d.Event}
		body, _ := json.Marshal(payload)
		mac := hmac.New(sha256.New, []byte(d.Secret))
		_, _ = mac.Write(body)
		req, err := http.NewRequestWithContext(ctx, "POST", d.URL, bytes.NewReader(body))
		if err != nil {
			_ = st.FinishWebhookDelivery(ctx, d, err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Orbitscale/0.1 webhook")
		req.Header.Set("X-Orbitscale-Event", d.Event.Type)
		req.Header.Set("X-Orbitscale-Delivery", strconv.FormatInt(d.ID, 10))
		req.Header.Set("X-Orbitscale-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		resp, err := client.Do(req)
		if err != nil {
			_ = st.FinishWebhookDelivery(context.WithoutCancel(ctx), d, err)
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			err = fmt.Errorf("webhook returned %s: %s", resp.Status, string(respBody))
		}
		if err := st.FinishWebhookDelivery(context.WithoutCancel(ctx), d, err); err != nil {
			log.Warn("webhook finish failed", "error", err, "delivery_id", d.ID)
			continue
		}
		if err != nil {
			log.Warn("webhook delivery failed", "delivery_id", d.ID, "url", redact.URL(d.URL), "error", redact.String(err.Error()))
		} else {
			log.Info("webhook delivered", "delivery_id", d.ID, "event", d.Event.Type, "url", redact.URL(d.URL))
		}
	}
}

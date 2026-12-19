// Read-only connectivity check. Requires auth:challenge. Sends no mail.
package main

import (
	"context"
	"log"
	"os"
	"time"

	ak0 "github.com/ak0-app/ak0-go"
)

func main() {
	client, err := ak0.NewClientWithOptions(os.Getenv("AK0_APP_SERVICE_KEY"), ak0.Options{Origin: os.Getenv("AK0_API_ORIGIN")})
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, err := client.GetMailReadiness(ctx)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Environment: %s, OTP enabled: %t, queue: %s, delivery: %s", client.Environment(), status.EmailOTPEnabled, status.QueueBinding, status.Delivery)
}

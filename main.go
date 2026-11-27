package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"time"
)

func checkTLS(host string) error {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		host+":443",
		&tls.Config{MinVersion: tls.VersionTLS12},
	)
	if err != nil {
		return fmt.Errorf("TLS 연결 실패: %w", err)
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return fmt.Errorf("서버 인증서 없음")
	}

	leaf := certs[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("인증서 유효기간 만료 또는 미도래 (%s ~ %s)", leaf.NotBefore.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02"))
	}

	fmt.Printf("[TLS 정상] 발급 대상: %s | 만료일: %s | TLS 버전: %x\n",
		leaf.Subject.CommonName, leaf.NotAfter.Format("2006-01-02"), conn.ConnectionState().Version)
	return nil
}

func checkHTTPStatus(targetURL string) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("리다이렉트 횟수 초과")
			}
			return nil
		},
	}

	resp, err := client.Get(targetURL)
	if err != nil {
		return fmt.Errorf("HTTP 요청 실패: %w", err)
	}
	defer resp.Body.Close()

	fmt.Printf("[HTTP 응답] 최종 URL: %s | 상태 코드: %d\n", resp.Request.URL.String(), resp.StatusCode)
	return nil
}

func main() {
	if len(os.Args) < 3 {
		fmt.Println("사용법: go run main.go <호스트명> <전체URL>")
		fmt.Println("예시: go run main.go example.com https://example.com")
		return
	}

	host := os.Args[1]
	targetURL := os.Args[2]

	if err := checkTLS(host); err != nil {
		fmt.Println("[TLS 경고]", err)
	}
	if err := checkHTTPStatus(targetURL); err != nil {
		fmt.Println("[HTTP 경고]", err)
	}
}

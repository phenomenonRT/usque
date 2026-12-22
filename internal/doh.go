package internal

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Обход блокировки DNS для регистрации устройства (--bypass-doh).
//
// Сам туннель MASQUE адресов по доменным именам не резолвит (см. bypass.go) —
// там это не нужно, в коде зашиты IP. Но первая регистрация устройства и
// управление аккаунтом (cmd/register.go, cmd/account.go) идут обычными HTTPS
// запросами на api.cloudflareclient.com, и имя резолвится через системный
// DNS. Это отдельная точка, по которой ТСПУ тоже умеет бить — подменой или
// дропом ответа DNS на этот домен, даже если сам MASQUE-туннель уже обходит
// блокировку по IP/SNI.
//
// dohResolveHost обходит это: вместо системного резолвера опрашивает
// публичный DoH-резолвер (DNS поверх HTTPS) по его собственному литеральному
// IP с нужным SNI — то есть ровно тот же приём с SNI "в обход DNS", что
// используется для самого MASQUE через BypassSNIs, только здесь он применяется
// к резолву имени api.cloudflareclient.com. Запрос идёт в формате
// application/dns-json (поддерживается Cloudflare и Google), чтобы не писать
// руками парсер бинарного DNS-формата — лишний риск ошибки в непроверяемом
// компилятором коде.
var dohProviders = []struct {
	ip  string
	sni string
}{
	{"1.1.1.1", "cloudflare-dns.com"},
	{"8.8.8.8", "dns.google"},
	{"9.9.9.9", "dns.quad9.net"},
}

type dohAnswer struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// dohResolveHost возвращает первый IPv4/IPv6-адрес для host, полученный через
// один из провайдеров DoH, перебирая их по очереди, пока один не ответит.
func dohResolveHost(ctx context.Context, host string) (string, error) {
	var lastErr error
	for _, p := range dohProviders {
		ip, err := queryDoH(ctx, p.ip, p.sni, host)
		if err == nil && ip != "" {
			return ip, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DoH provider returned an answer for %s", host)
	}
	return "", lastErr
}

func queryDoH(ctx context.Context, serverIP, sni, host string) (string, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			// Коннектимся по литеральному IP резолвера, а не по его доменному
			// имени: само имя резолвера тоже пришлось бы резолвить обычным
			// DNS, и мы бы просто перенесли проблему на шаг раньше.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(serverIP, "443"))
			},
			TLSClientConfig: &tls.Config{ServerName: sni},
		},
	}
	defer client.CloseIdleConnections()

	url := fmt.Sprintf("https://%s/dns-query?name=%s&type=A", sni, host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("doh provider %s returned status %d", serverIP, resp.StatusCode)
	}

	var parsed dohAnswer
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	for _, a := range parsed.Answer {
		if a.Type == 1 { // A-запись
			if ip := net.ParseIP(a.Data); ip != nil {
				return a.Data, nil
			}
		}
	}
	return "", fmt.Errorf("doh provider %s: no A record for %s", serverIP, host)
}

// NewDoHBypassDialContext возвращает DialContext для http.Transport, который
// для соединений с host резолвит адрес через DoH (см. выше) вместо системного
// DNS, а для всех остальных host работает как обычный net.Dialer.DialContext.
// TLS проверка сертификата идёт как обычно, по настоящему имени host — меняется
// только то, как узнаётся IP для подключения.
func NewDoHBypassDialContext(host string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		reqHost, port, err := net.SplitHostPort(addr)
		if err != nil {
			reqHost, port = addr, "443"
		}
		if reqHost != host {
			return dialer.DialContext(ctx, network, addr)
		}
		ip, err := dohResolveHost(ctx, host)
		if err != nil {
			// DoH не удался (например, сами DoH-провайдеры тоже заблокированы) —
			// не ломаем соединение окончательно, пробуем обычный системный DNS,
			// как если бы --bypass-doh не было включено.
			return dialer.DialContext(ctx, network, addr)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
	}
}

// NewAutoDoHFallbackDialContext возвращает DialContext, который для host
// сперва пробует обычное подключение (системный DNS — быстрее и ничего не
// меняет, если сеть не блокирует), и только при ошибке соединения
// (DNS-подмена ТСПУ обычно выглядит не как сбой резолва, а как
// недоступный/сброшенный адрес на этапе TCP/TLS — то есть именно так, как
// это здесь ловится) один раз повторяет попытку через DoH. Это и есть
// --bypass-doh по умолчанию, без необходимости знать о существовании флага:
// флаг остаётся как явное принудительное включение (сразу через DoH, без
// первой — заведомо бесполезной в такой сети — попытки).
func NewAutoDoHFallbackDialContext(host string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	bypass := NewDoHBypassDialContext(host)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		reqHost, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			reqHost = addr
		}
		if reqHost != host {
			return dialer.DialContext(ctx, network, addr)
		}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		return bypass(ctx, network, addr)
	}
}

package api

import (
	"crypto/tls"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// TLSFragmentConfig управляет разбиением TLS ClientHello на несколько TCP-сегментов.
//
// Это клиентский обход DPI: системы вроде ТСПУ сопоставляют шаблон рукопожатия
// (в первую очередь SNI) в пределах одного сегмента/пакета. Если разорвать
// ClientHello в середине имени сервера, проверяющее устройство не видит цельный
// шаблон, а удалённый сервер без проблем собирает поток TCP.
//
// Нулевая конфигурация выключена. Auto включает разбиение по имени сервера,
// Multisplit — разбиение по всей записи мелкими кусками (аналог одноимённого
// режима zapret), Sizes задаёт сегменты явно и имеет приоритет над обоими.
//
// Здесь нет режима «disorder» (отправка сегментов не по порядку). У zapret он
// работает, потому что пакеты инжектятся через nfqueue с настоящими TCP
// seq-номерами независимо от физического порядка передачи. На обычном
// net.Conn такой возможности нет: ядро присваивает seq строго по порядку
// вызовов Write, поэтому перестановка Write-вызовов не меняет порядок
// передачи «ниже» потока, а просто переставляет местами сами байты —
// получится не обфусцированный, а испорченный ClientHello. Честная реализация
// требует сырых сокетов (CAP_NET_RAW) и платформозависима, поэтому её здесь
// нет.
type TLSFragmentConfig struct {
	// Auto — рвать ClientHello внутри имени сервера (SNI).
	Auto bool
	// Sizes — явные размеры первых сегментов в байтах.
	Sizes []int
	// Delay — пауза между сегментами.
	Delay time.Duration
	// Jitter — максимальное случайное смещение (в байтах, ±) точек разрыва.
	// Без него точка разрыва постоянна, а значит сама является признаком.
	Jitter int
	// Multisplit — резать не только SNI, а всю запись ClientHello на мелкие
	// куски размера MultisplitSize (± Jitter). Применяется, если Sizes не
	// заданы. В отличие от Auto, не требует разбора ClientHello целиком и
	// работает, даже если SNI не найден или отсутствует (--bypass-no-sni).
	Multisplit bool
	// MultisplitSize — размер куска в режиме Multisplit. По умолчанию (0) — 2
	// байта: оригинальный режим zapret режет TCP-поток по одному байту, но для
	// TLS-записи двух байт обычно достаточно, чтобы никакая сигнатура не
	// целиком помещалась в один сегмент, и это вдвое меньше сегментов.
	MultisplitSize int
}

// DefaultTLSFragmentConfig возвращает конфигурацию с автоматическим разбиением
// по SNI.
func DefaultTLSFragmentConfig() *TLSFragmentConfig {
	return &TLSFragmentConfig{Auto: true}
}

// Enabled сообщает, есть ли смысл заворачивать соединение во фрагментатор.
func (c *TLSFragmentConfig) Enabled() bool {
	return c != nil && (c.Auto || c.Multisplit || len(c.Sizes) > 0)
}

// TunnelCandidate — одна проверяемая комбинация «SNI + адрес сервера + транспорт».
// Клиент перебирает такие кандидаты, пока тоннель не поднимется.
type TunnelCandidate struct {
	TLSConfig *tls.Config
	Endpoint  net.Addr
	UseHTTP2  bool
	Label     string
	// InitialPacketSize, когда не ноль, задаёт размер первого QUIC-пакета для
	// этой попытки. Перебор разных значений не даёт DPI зацепиться за константу.
	InitialPacketSize uint16
	// LocalPort, когда не ноль, задаёт порт источника для QUIC-сокета
	// (некоторые DPI фильтруют по нему). Требует прав на привилегированные
	// порты; при неудаче попытка просто провалится.
	LocalPort int
	// FakeTTL, когда не ноль, включает отправку пакета-приманки перед
	// настоящим QUIC Initial: датаграмма того же вида, но с заниженным
	// TTL/hop limit, которая не должна доехать до Cloudflare, но должна быть
	// видна ТСПУ на более близких хопах. См. FakeQUICInitial. Только для QUIC
	// (игнорируется у HTTP/2-кандидатов — там нет отдельных UDP-пакетов).
	FakeTTL int
	// FakeTTLSize — размер пакета-приманки в байтах. 0 — такой же размер, как
	// у настоящего первого QUIC-пакета этой попытки.
	FakeTTLSize int
}

// wrapTLSFragment оборачивает соединение так, чтобы первый Write (TLS ClientHello)
// ушёл несколькими TCP-сегментами. Если конфигурация выключена, соединение
// возвращается без изменений.
func wrapTLSFragment(conn net.Conn, cfg *TLSFragmentConfig) net.Conn {
	if !cfg.Enabled() {
		return conn
	}
	return &fragmentConn{Conn: conn, cfg: cfg}
}

// maxTLSFragmentBuffer ограничивает буфер, который fragmentConn копит в ожидании
// целой записи ClientHello. Если запись не пришла целиком, буфер сбрасывается
// как есть — лучше отправить данные без дробления, чем задержать рукопожатие.
const maxTLSFragmentBuffer = 16 * 1024

// fragmentConn — net.Conn, разбивающий начало исходящего потока на сегменты.
//
// Первый Write у TLS — целая запись ClientHello. Чтобы оборвать её в середине
// SNI, буфер копится до целой записи, затем план дробления вычисляется по
// фактическому содержимому (planFor), и данные уходят сегментами. Всё, что идёт
// после, пишется напрямую. Явно заданные Sizes применяются сразу, без ожидания
// записи.
type fragmentConn struct {
	net.Conn
	cfg *TLSFragmentConfig

	buf         []byte
	plan        []int
	planReady   bool
	passthrough bool
}

func (c *fragmentConn) Write(b []byte) (int, error) {
	if c.passthrough || !c.cfg.Enabled() {
		return c.Conn.Write(b)
	}

	if !c.planReady && len(c.cfg.Sizes) > 0 {
		c.plan = c.cfg.Sizes
		c.planReady = true
	}

	c.buf = append(c.buf, b...)

	if !c.planReady {
		total, decided, isTLS := tlsRecordTotal(c.buf)
		switch {
		case !decided:
			// Ещё не видно даже заголовка записи — ждём, но не бесконечно.
			if len(c.buf) < maxTLSFragmentBuffer {
				return len(b), nil
			}
			c.plan = nil
			c.planReady = true
		case !isTLS || total > len(c.buf):
			if isTLS && total <= maxTLSFragmentBuffer {
				return len(b), nil // ждём остаток записи
			}
			// Не TLS или запись неразумно большая — шлём как есть.
			c.plan = nil
			c.planReady = true
		default:
			c.plan = c.cfg.planFor(c.buf)
			c.planReady = true
		}
	}

	return len(b), c.flush()
}

// flush отправляет накопленное: сначала сегменты по плану, затем остаток целиком.
// После этого соединение работает как обычное.
func (c *fragmentConn) flush() error {
	defer func() {
		c.buf = nil
		c.passthrough = true
	}()

	rest := c.buf
	for _, n := range c.plan {
		if n <= 0 || len(rest) == 0 {
			break
		}
		if n > len(rest) {
			n = len(rest)
		}
		if err := writeAll(c.Conn, rest[:n]); err != nil {
			return err
		}
		rest = rest[n:]
		if c.cfg.Delay > 0 {
			time.Sleep(c.cfg.Delay)
		}
	}
	if len(rest) > 0 {
		if err := writeAll(c.Conn, rest); err != nil {
			return err
		}
	}
	return nil
}

// planFor выбирает, на какие сегменты разрезать первую запись ClientHello.
// Возвращаются размеры сегментов (как у явных Sizes), а не смещения.
//
// Явные Sizes имеют приоритет. Затем Multisplit — резать всю запись мелкими
// кусками. Иначе (Auto) берутся две точки внутри имени сервера (SNI): именно
// его ищет DPI, и разрыв внутри имени не даёт собрать шаблон — ни цельного
// имени, ни цельного ClientHello. Если ClientHello разобрать не удалось,
// используется классический разрыв после первого байта.
func (c *TLSFragmentConfig) planFor(buf []byte) []int {
	if len(c.Sizes) > 0 {
		return c.Sizes
	}
	if c.Multisplit {
		return c.multisplitPlan(len(buf))
	}
	start, end, ok := clientHelloSNI(buf)
	if !ok || end-start < 3 {
		return []int{1}
	}

	n := end - start
	offsets := []int{start + n/3, start + 2*n/3}
	if c.Jitter > 0 {
		for i := range offsets {
			offsets[i] += rand.IntN(2*c.Jitter+1) - c.Jitter
		}
	}

	sizes := make([]int, 0, len(offsets))
	prev := 0
	for _, off := range offsets {
		if off <= start || off >= end || off <= prev {
			continue
		}
		sizes = append(sizes, off-prev)
		prev = off
	}
	if len(sizes) == 0 {
		return []int{1}
	}
	return sizes
}

// multisplitPlan режет запись длиной total на мелкие куски по MultisplitSize
// байт (± Jitter), независимо от того, где внутри записи лежит SNI. Это
// клиентский аналог режима "multisplit" у zapret: вместо точечного разрыва
// имени сервера — дробление всей записи, так что ни один сегмент не содержит
// сигнатуры целиком, даже если DPI ищет что-то помимо SNI (ALPN, версию TLS и
// т.п.), и обфускация не зависит от того, нашёлся ли SNI в ClientHello вообще.
func (c *TLSFragmentConfig) multisplitPlan(total int) []int {
	chunk := c.MultisplitSize
	if chunk <= 0 {
		chunk = 2
	}
	if total <= 0 {
		return nil
	}

	var sizes []int
	for total > 0 {
		n := chunk
		if c.Jitter > 0 {
			n += rand.IntN(2*c.Jitter+1) - c.Jitter
		}
		if n < 1 {
			n = 1
		}
		if n > total {
			n = total
		}
		sizes = append(sizes, n)
		total -= n
	}
	return sizes
}

// tlsRecordTotal разбирает заголовок первой TLS-записи.
//
// decided=false означает, что байтов ещё мало для решения. isTLS=false — что
// поток не похож на TLS-рукопожатие. В противном случае total — полный размер
// записи (заголовок + полезная нагрузка).
func tlsRecordTotal(buf []byte) (total int, decided bool, isTLS bool) {
	if len(buf) < 5 {
		return 0, false, false
	}
	if buf[0] != 0x16 || buf[1] != 0x03 { // not a handshake record
		return 0, true, false
	}
	n := int(buf[3])<<8 | int(buf[4])
	if n <= 0 || n > 16*1024 {
		return 0, true, false
	}
	return 5 + n, true, true
}

// clientHelloSNI находит границы имени сервера внутри записи TLS ClientHello.
// start/end — абсолютные смещения в buf, end не включается.
func clientHelloSNI(buf []byte) (start, end int, ok bool) {
	if len(buf) < 9 || buf[0] != 0x16 || buf[5] != 0x01 {
		return 0, 0, false
	}
	p := 9 // record(5) + handshake header(4)

	// client_version(2) + random(32)
	if p+34 > len(buf) {
		return 0, 0, false
	}
	p += 34

	// session_id
	if p+1 > len(buf) {
		return 0, 0, false
	}
	sidLen := int(buf[p])
	p++
	if p+sidLen > len(buf) {
		return 0, 0, false
	}
	p += sidLen

	// cipher_suites
	if p+2 > len(buf) {
		return 0, 0, false
	}
	csLen := int(buf[p])<<8 | int(buf[p+1])
	p += 2
	if p+csLen > len(buf) {
		return 0, 0, false
	}
	p += csLen

	// compression_methods
	if p+1 > len(buf) {
		return 0, 0, false
	}
	cmLen := int(buf[p])
	p++
	if p+cmLen > len(buf) {
		return 0, 0, false
	}
	p += cmLen

	// extensions
	if p+2 > len(buf) {
		return 0, 0, false
	}
	extLen := int(buf[p])<<8 | int(buf[p+1])
	p += 2
	if p+extLen > len(buf) {
		return 0, 0, false
	}
	extEnd := p + extLen
	for p+4 <= extEnd {
		etype := int(buf[p])<<8 | int(buf[p+1])
		elen := int(buf[p+2])<<8 | int(buf[p+3])
		p += 4
		if p+elen > extEnd {
			return 0, 0, false
		}
		if etype != 0 { // server_name
			p += elen
			continue
		}
		// server_name: list_len(2), name_type(1), host_len(2), host
		if elen < 5 || p+5 > extEnd {
			return 0, 0, false
		}
		hostLen := int(buf[p+3])<<8 | int(buf[p+4])
		if p+5+hostLen > extEnd {
			return 0, 0, false
		}
		return p + 5, p + 5 + hostLen, hostLen > 0
	}
	return 0, 0, false
}

// FakeQUICInitial строит пакет-приманку в форме QUIC Initial (RFC 9000 §17.2.2):
// корректные поля версии и длины, но случайное содержимое — валидным
// QUIC-пакетом (криптографически) он не является, и не обязан быть.
//
// Смысл не в том, чтобы обмануть Cloudflare — он не увидит эту датаграмму
// вовсе из-за заниженного TTL (см. sendFakeQUICInitial), — а в том, чтобы дать
// ТСПУ на более близких хопах нечто похожее на начало нового QUIC-соединения,
// отдельное от настоящего Initial, который уходит следом с обычным TTL. Это
// адаптация приёма "fake" из zapret к QUIC: там поддельный сегмент инжектится
// в то же TCP-соединение и требует сырых сокетов (нужно вмешиваться в поток,
// которым уже управляет ядро); здесь это независимая UDP-датаграмма, для
// которой достаточно обычного сокета и обычной опции TTL — ни то, ни другое
// не требует привилегий.
//
// size — желаемый общий размер датаграммы в байтах; значения меньше 1200
// (минимум для Initial по RFC 9000) поднимаются до 1200.
func FakeQUICInitial(size int) []byte {
	if size < 1200 {
		size = 1200
	}

	dcidLen := 8 + rand.IntN(13) // 8..20, как ConnectionIDLength у настоящего транспорта
	scidLen := 8 + rand.IntN(13)
	pnLen := 1 + rand.IntN(4) // 1..4 байта номера пакета

	pkt := make([]byte, 0, size)
	// Первый байт: Header Form=1, Fixed=1, тип=00 (Initial), Reserved=00,
	// длина номера пакета - 1.
	pkt = append(pkt, 0xC0|byte(pnLen-1))
	pkt = binary.BigEndian.AppendUint32(pkt, 1) // версия: QUIC v1
	pkt = append(pkt, byte(dcidLen))
	pkt = appendRandomBytes(pkt, dcidLen)
	pkt = append(pkt, byte(scidLen))
	pkt = appendRandomBytes(pkt, scidLen)
	pkt = append(pkt, 0x00) // Token Length = 0 (однобайтовый varint)

	// Место под Length (varint, 2-байтовая форма — с запасом хватает на любой
	// размер датаграммы, с которым работает usque). Перезаписывается ниже,
	// когда известна фактическая длина остатка.
	lengthPos := len(pkt)
	pkt = append(pkt, 0, 0)
	pkt = appendRandomBytes(pkt, pnLen)

	remaining := size - len(pkt)
	if remaining < 0 {
		remaining = 0
	}
	pkt = appendRandomBytes(pkt, remaining)

	payloadLen := pnLen + remaining
	binary.BigEndian.PutUint16(pkt[lengthPos:], uint16(payloadLen)|0x4000)

	if len(pkt) > size {
		pkt = pkt[:size]
	}
	return pkt
}

// appendRandomBytes дописывает n случайных байт к dst. Случайность здесь не
// криптографическая — пакет и так не является настоящим QUIC-соединением,
// важно лишь не иметь постоянного содержимого (оно само стало бы признаком).
func appendRandomBytes(dst []byte, n int) []byte {
	for n >= 8 {
		dst = binary.BigEndian.AppendUint64(dst, rand.Uint64())
		n -= 8
	}
	if n > 0 {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], rand.Uint64())
		dst = append(dst, buf[:n]...)
	}
	return dst
}

// sendFakeQUICInitial отправляет пакет-приманку (FakeQUICInitial) на endpoint
// с заниженным TTL/hop limit, затем возвращает TTL сокета к исходному
// значению, чтобы оно не повлияло на последующее настоящее подключение по
// тому же сокету. Ошибки не возвращаются и не логируются здесь: неудача
// приманки не должна мешать установлению настоящего туннеля, который
// выполняется сразу вслед за этим вызовом.
func sendFakeQUICInitial(conn *net.UDPConn, endpoint *net.UDPAddr, ttl, size int) {
	if conn == nil || endpoint == nil || ttl <= 0 {
		return
	}
	pkt := FakeQUICInitial(size)

	if endpoint.IP.To4() != nil {
		pc := ipv4.NewConn(conn)
		orig, err := pc.TTL()
		if err != nil {
			return
		}
		if pc.SetTTL(ttl) != nil {
			return
		}
		_, _ = conn.WriteToUDP(pkt, endpoint)
		_ = pc.SetTTL(orig)
		return
	}

	pc := ipv6.NewConn(conn)
	orig, err := pc.HopLimit()
	if err != nil {
		return
	}
	if pc.SetHopLimit(ttl) != nil {
		return
	}
	_, _ = conn.WriteToUDP(pkt, endpoint)
	_ = pc.SetHopLimit(orig)
}

// writeAll пишет весь буфер, повторяя Write при короткой записи.
func writeAll(w net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return net.ErrClosed
		}
		b = b[n:]
	}
	return nil
}

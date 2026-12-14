package internal

import (
	"crypto/tls"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
)

// Параметры обхода ТСПУ (DPI) для клиента usque.
//
// Всё, что здесь описано, работает только на стороне клиента: протокол MASQUE
// и сервер Cloudflare остаются без изменений. Смысл обхода — подобрать такую
// комбинацию адреса сервера, порта, SNI и транспорта (QUIC/HTTP2), которая
// проходит через конкретную сеть, и выдавать её как можно меньше похожей на
// типовой трафик WARP.
//
// Список адресов и портов взят из документации Cloudflare
// (https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/):
//   - MASQUE (WARP): IPv4 162.159.197.0/24, IPv6 2606:4700:102::/48,
//     основной порт UDP 443, запасные UDP 500/1701/4500/4443/8443/8095, TCP 443;
//   - потребительский WARP (1.1.1.1 with WARP): IPv4 162.159.192.0/24;
//   - WARP по WireGuard: IPv4 162.159.193.0/24, IPv6 2606:4700:100::/48
//     (другой транспорт, но те же узлы, поэтому адреса идут запасными);
//   - MASQUE в FedRAMP High: IPv4 162.159.239.0/24, IPv6 2606:4700:105::/48;
//   - эта сборка usque: endpoint_v4 = 162.159.198.1, endpoint_v6 = 2606:4700:103::.

// BypassEndpointsV4 — запасные IPv4-адреса WARP/MASQUE. Первым в переборе
// всегда идёт адрес из config.json; этот список используется как fallback,
// когда основной адрес заблокирован.
//
// Порядок — «по одному представителю каждой сети»: перебор идёт «в ширину» и
// обрывается на maxBypassCandidates, поэтому при обходе «вглубь» одной сети до
// остальных дело может не дойти (сеть 162.159.204.0/24 не проверялась вообще —
// это ловит TestSweepCoversEveryWARPGNetwork). Дальше — глубина по
// документированной сети MASQUE и вторые адреса остальных сетей.
//
// Все адреса лежат внутри подсетей из BypassCIDRsV4: это нужно, чтобы на
// OpenWrt можно было увести эти сети мимо тоннеля (см. USQUE_BYPASS_V4_CIDRS
// в scripts/ipk/proto/lib/netifd/proto/usque.sh). Если добавляете адрес,
// добавьте и его подсеть там же.
var BypassEndpointsV4 = []string{
	// По одному адресу из каждой сети (в нашем списке их семь).
	"162.159.197.1", // MASQUE по документации Cloudflare
	"162.159.198.1", // сеть из config.json этой сборки usque
	"162.159.192.1", // потребительский WARP (1.1.1.1 with WARP)
	"162.159.193.1", // WARP по WireGuard
	"162.159.195.1",
	"162.159.204.1",
	"162.159.239.1", // MASQUE в FedRAMP High
	// Глубина документированной сети MASQUE.
	"162.159.197.2",
	"162.159.197.3",
	"162.159.197.4",
	"162.159.197.5",
	"162.159.197.6",
	"162.159.197.7",
	"162.159.197.8",
	"162.159.197.16",
	"162.159.197.32",
	"162.159.197.64",
	"162.159.197.96",
	"162.159.197.128",
	"162.159.197.192",
	"162.159.197.200",
	"162.159.197.254",
	// Вторые адреса остальных сетей.
	"162.159.198.2",
	"162.159.192.2",
	"162.159.193.2",
	"162.159.195.2",
	"162.159.204.2",
}

// BypassEndpointsV6 — запасные IPv6-адреса WARP/MASQUE. Порядок такой же:
// сначала по одному адресу из каждой известной сети, затем глубина
// документированной сети MASQUE — иначе до остальных сетей перебор не дойдёт.
var BypassEndpointsV6 = []string{
	"2606:4700:102::1", // MASQUE по документации Cloudflare
	"2606:4700:103::1", // эта сборка usque берёт отсюда endpoint_v6
	"2606:4700:100::1", // WARP по WireGuard
	"2606:4700:105::1", // MASQUE в FedRAMP High
	"2606:4700:102::2",
	"2606:4700:102::3",
	"2606:4700:102::4",
	"2606:4700:102::8",
	"2606:4700:102::16",
	"2606:4700:102::64",
	"2606:4700:102::128",
}

// BypassCIDRsV4 / BypassCIDRsV6 — подсети, покрывающие BypassEndpointsV4/V6.
// На OpenWrt в режиме обхода они уводятся мимо тоннеля, чтобы перебор адресов
// не ушёл сам в себя. Держите в синхроне со скриптом протокола.
var (
	BypassCIDRsV4 = []string{
		"162.159.192.0/24",
		"162.159.193.0/24",
		"162.159.195.0/24",
		"162.159.197.0/24",
		"162.159.198.0/24",
		"162.159.204.0/24",
		"162.159.239.0/24",
	}
	BypassCIDRsV6 = []string{
		"2606:4700:100::/48",
		"2606:4700:102::/48",
		"2606:4700:103::/48",
		"2606:4700:105::/48",
	}
)

// BypassSNIs — имена, которые подставляются в TLS SNI. Автор usque отмечает,
// что соединение продолжает работать с любым именем: сертификат сервера не
// проверяется по имени, а привязка идёт к публичному ключу эндпоинта. Поэтому
// ТСПУ, режущее стандартное имя WARP, обходится его заменой.
//
// В этом списке сначала идут имена Cloudflare, затем нейтральные имена вне
// Cloudflare. При переборе порядок меняется: имена вне Cloudflare пробуются
// первыми (orderSNIsForSweep), потому что сервер принимает любое имя, а ТСПУ
// режет домены Cloudflare по SNI. Свои имена можно задать флагом --bypass-sni,
// он полностью заменяет этот список.
var BypassSNIs = []string{
	ConnectSNI,  // consumer-masque.cloudflareclient.com — стандартное
	ZeroTierSNI, // zt-masque.cloudflareclient.com — рекомендует автор usque
	"one.one.one.one",
	"www.cloudflare.com",
	// Нейтральные имена вне Cloudflare (TLS 1.3). Сертификат проверяется по
	// публичному ключу, поэтому подходит любое имя; эти — на случай блокировки
	// доменов Cloudflare целиком.
	"www.microsoft.com",
	"www.apple.com",
	"www.bing.com",
}

// BypassQUICPorts — порты UDP для перебора. 443 идёт первым, затем запасные.
var BypassQUICPorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}

// BypassH2Port — порт TCP для HTTP/2. Cloudflare принимает HTTP/2 только на 443.
const BypassH2Port = 443

// BypassInitialPacketSize — размер первого QUIC-пакета при обходе. 1200 — это
// минимум по RFC 9000 и одновременно отключение PMTU-зондирования крупными
// пакетами, которые ТСПУ часто дропает молча.
const BypassInitialPacketSize = 1200

// BypassPacketSizeJitter — на сколько байт можно случайно увеличить первый
// пакет относительно BypassInitialPacketSize. Постоянный размер сам по себе
// является признаком: набор «ровно 1200 байт в каждую сторону» легко отфильтровать.
const BypassPacketSizeJitter = 80

// QUICDatagramOverhead — запас в байтах между размером UDP-пакета QUIC и самым
// большим IP-пакетом, который помещается в него как HTTP-датаграмма CONNECT-IP.
// Складывается из короткого заголовка QUIC (флаги, ID соединения до 20 байт,
// номер пакета), тега AEAD (16), заголовка кадра DATAGRAM, идентификатора потока
// и нулевого Context ID. Берём худший случай с небольшим запасом.
const QUICDatagramOverhead = 50

// TunnelMTUForPacketSize возвращает наибольший MTU туннеля, при котором IP-пакет
// целиком помещается в QUIC-датаграмму, если размер UDP-пакета зафиксирован и
// равен packetSize (PMTU-зондирование отключено). При packetSize == 0
// зондирование включено, предела нет, и функция возвращает 0.
//
// Без этого полноразмерные пакеты (MTU 1280 при пакетах QUIC в 1200–1280 байт)
// молча теряются: маленькие пакеты проходят, а TCP-сегменты и TLS — нет.
func TunnelMTUForPacketSize(packetSize uint16) int {
	if packetSize == 0 {
		return 0
	}
	mtu := int(packetSize) - QUICDatagramOverhead
	if mtu < 0 {
		return 0
	}
	return mtu
}

// BypassFragmentJitter — максимальное случайное смещение (± в байтах) точек
// разрыва TLS ClientHello. Без него точки разрыва постоянны и сами становятся
// признаком.
const BypassFragmentJitter = 2

// RandomHostsInCIDRv4 возвращает до n уникальных IPv4-адресов, случайно
// выбранных внутри перечисленных /24-подсетей (обычно BypassCIDRsV4),
// исключая адреса из exclude. Нужна для --bypass-ip-sweep: адреса из
// BypassEndpointsV4 — это ровно те немногие, что явно перечислены в этом
// файле и потому первыми попадут в любой список блокировки, а анонсируемая
// Cloudflare подсеть /24 обычно отвечает тем же аникастом целиком. Если n
// больше, чем нашлось новых адресов, возвращается сколько получилось — без
// ошибки.
//
// Поддерживаются только /24: это весь набор известных подсетей Cloudflare для
// WARP/MASQUE (см. BypassCIDRsV4). Для IPv6 (/48 в BypassCIDRsV6) случайный
// перебор не делается и эта функция его не поддерживает: угадать живой адрес
// среди 2^80 возможных для нас непосильно, такой перебор только распылил бы
// усилия впустую.
func RandomHostsInCIDRv4(cidrs []string, n int, exclude map[string]struct{}) []string {
	if n <= 0 {
		return nil
	}

	var bases [][4]byte
	for _, c := range cidrs {
		ip, ipnet, err := net.ParseCIDR(c)
		if err != nil || ip.To4() == nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones != 24 {
			continue // поддерживаются только /24
		}
		base := ipnet.IP.To4()
		if base == nil {
			continue
		}
		var b [4]byte
		copy(b[:], base)
		bases = append(bases, b)
	}
	if len(bases) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(exclude)+n)
	for k := range exclude {
		seen[k] = struct{}{}
	}

	var out []string
	maxAttempts := n * 20 // с запасом, чтобы не зациклиться при частых повторах
	for attempts := 0; len(out) < n && attempts < maxAttempts; attempts++ {
		b := bases[rand.IntN(len(bases))]
		b[3] = byte(1 + rand.IntN(254)) // 1..254: не сеть (.0) и не broadcast (.255)
		ip := net.IPv4(b[0], b[1], b[2], b[3]).String()
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

// TLSCurvesForName переводит имя профиля кривых TLS в список для tls.Config.
//
// Профиль влияет и на обход блокировок, а не только на криптографию:
//   - "auto" — дефолты Go: в Go 1.24+ ClientHello несёт пост-квантовую долю
//     X25519MLKEM768 и вырастает примерно до 1.7 КБ;
//   - "p256" — только P-256: ClientHello ужимается примерно до 300 байт (его
//     проще разрезать на сегменты и он меньше похож на экзотику), а если сервер
//     отвечает HelloRetryRequest и просит P-256, лишний круг пропускается;
//   - "x25519" — только X25519, без пост-квантовой доли.
func TLSCurvesForName(name string) ([]tls.CurveID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto", "default":
		return nil, nil
	case "p256", "p-256", "secp256r1":
		return []tls.CurveID{tls.CurveP256}, nil
	case "x25519":
		return []tls.CurveID{tls.X25519}, nil
	default:
		return nil, fmt.Errorf("unknown TLS curve %q: use auto, p256 or x25519", name)
	}
}

// AlternateCurveName возвращает противоположный профиль кривых: если основной
// ClientHello ужат до P-256, альтернатива — дефолты Go, и наоборот. Так перебор
// не зависит от того, какую кривую поддерживает сервер: проверяются оба варианта.
func AlternateCurveName(name string) string {
	curves, err := TLSCurvesForName(name)
	if err != nil {
		return ""
	}
	if len(curves) == 1 && curves[0] == tls.CurveP256 {
		return "auto"
	}
	return "p256"
}

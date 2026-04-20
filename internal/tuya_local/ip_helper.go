package tuya_local

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

func GetMyIPAddr() (string, error) {
	// Получаем локальный IP-адрес, подключаясь к 8.8.8.8:80
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return strings.Split(conn.LocalAddr().String(), ":")[0], nil
}

func GetMyIP() (string, error) {
	ip, err := GetMyIPAddr()
	if err != nil {
		return "", err
	}
	// Предполагаем сеть /24
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return "", fmt.Errorf("invalid IP address format")
	}
	return fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2]), nil
}

func GetMyIPs(verbose bool, ask int) map[string]bool {
	// В Go нет прямых аналогов netifaces или psutil, поэтому используем стандартный пакет net
	return GetMyIPsViaNet(verbose, ask)
}

func GetMyIPsViaNet(verbose bool, ask int) map[string]bool {
	ips := make(map[string]bool)
	interfaces, err := net.Interfaces()
	if err != nil {
		return ips
	}

	reader := bufio.NewReader(os.Stdin)

	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue // Пропускаем loopback
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue // Пропускаем не IPv4 адреса
			}

			// Маска подсети по умолчанию /24
			mask := ipNet.Mask
			if mask == nil {
				mask = net.CIDRMask(24, 32)
			}
			network := &net.IPNet{IP: ipNet.IP.Mask(mask), Mask: mask}
			networkStr := network.String()

			if strings.HasPrefix(networkStr, "127.") {
				continue // Пропускаем loopback
			}

			if ask > 0 && ask != 2 {
				fmt.Printf(
					"Scan network %s from interface %s ([Y]es/[n]o/[a]ll yes): ",
					networkStr, iface.Name,
				)
				answer, _ := reader.ReadString('\n')
				answer = strings.TrimSpace(strings.ToLower(answer))
				if strings.HasPrefix(answer, "a") {
					ask = 2
				} else if strings.Contains(answer, "n") {
					continue
				}
			}

			if verbose {
				fmt.Printf("Adding Network %s to the force-scan list\n", networkStr)
			}
			ips[networkStr] = true
		}
	}
	return ips
}

// getIPToBroadcast возвращает map, где ключ — broadcast-адрес, а значение — IP-адрес интерфейса.
func GetIPToBroadcast() map[string]string {
	ipToBroadcast := make(map[string]string)

	interfaces, err := net.Interfaces()
	if err != nil {
		// Если не удалось получить интерфейсы, возвращаем дефолтный broadcast
		ip, _ := GetMyIPAddr()
		ipToBroadcast["255.255.255.255"] = ip
		return ipToBroadcast
	}

	for _, iface := range interfaces {
		// Пропускаем loopback-интерфейсы
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue // Пропускаем не IPv4 адреса
			}

			// Вычисляем broadcast-адрес
			broadcast := CalculateBroadcast(ipNet)
			ipStr := ipNet.IP.String()
			broadcastStr := broadcast.String()

			// Пропускаем, если broadcast совпадает с IP или некорректен
			if broadcastStr == ipStr || broadcastStr == "0.0.0.0" {
				continue
			}

			ipToBroadcast[broadcastStr] = ipStr
		}
	}

	// Если не нашли ни одного broadcast-адреса, возвращаем дефолтный
	if len(ipToBroadcast) == 0 {
		ip, _ := GetMyIPAddr()
		ipToBroadcast["255.255.255.255"] = ip
	}

	return ipToBroadcast
}

// calculateBroadcast вычисляет broadcast-адрес для заданной подсети
func CalculateBroadcast(ipNet *net.IPNet) net.IP {
	ip := ipNet.IP.To4()
	mask := ipNet.Mask
	if mask == nil {
		mask = net.CIDRMask(24, 32) // Дефолтная маска /24
	}

	broadcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		broadcast[i] = ip[i] | ^mask[i]
	}
	return broadcast
}

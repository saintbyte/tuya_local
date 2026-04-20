package main

import (
	"fmt"
	"github.com/saintbyte/tuya_local/internal/tuya_local"
	"log/slog"
	"net"
)

type ReceiveData struct {
	ToPort   int16
	FromAddr net.Addr
	Data     []byte
}

func Receive(connection net.PacketConn, writeChan chan ReceiveData) {
	buf := make([]byte, 1024)
	for {
		_, addr, err := connection.ReadFrom(buf)
		if err != nil {
			fmt.Println("Error reading datagram:", err)
			continue
		}
		localAddress := connection.LocalAddr().(*net.UDPAddr)
		writeChan <- ReceiveData{int16(localAddress.Port), addr, buf}
	}
}

func ProcessData(data ReceiveData) {
	fmt.Println("-----------------------------")
	fmt.Println("From:", data.FromAddr.String())
	fmt.Println("To Port:", data.ToPort)
	fmt.Println("Received data:", data.Data)
	if tuya_local.HasSuffix(data.Data) {
		fmt.Println("Tuya Data")
	} else {
		fmt.Println("Tuya NOT Data")
	}
	header, err := tuya_local.ParseHeader(data.Data)
	if err != nil {
		fmt.Println("ParseHeader error", err)
		return
	}
	slog.Info("Header:", header)
	fmt.Println("Header.Prefix:", header.Prefix)
	fmt.Println("Header.Seqno:", header.Seqno)
	fmt.Println("Header.Cmd:", header.Cmd)
	CmdDescription, ok := tuya_local.СmdTypeMap[int(header.Cmd)]
	if ok {
		fmt.Println("CmdDescription:", CmdDescription)
	}
	fmt.Println("Header.Length:", header.Length)
	fmt.Println("Header.TotalLength:", header.TotalLength)
}

func createUPDServer(port int16) net.PacketConn {
	address := fmt.Sprintf(":%d", port)
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		fmt.Println("Error creating socket:", err)
		return nil
	}
	fmt.Println(fmt.Sprintf("Listening on :%d", port))
	return conn
}

func main() {
	verbose := true
	ask := 0
	networks := tuya_local.GetMyIPs(verbose, ask)
	fmt.Println("Networks:")
	for net := range networks {
		fmt.Println(" - " + net)
	}
	//--------------------
	broadcasts := tuya_local.GetIPToBroadcast()
	fmt.Println("Broadcast:")
	for k, v := range broadcasts {
		fmt.Println(" - " + k + "=" + v)
	}

	//--------------------
	conn6666 := createUPDServer(6666)
	conn6667 := createUPDServer(6667)
	conn7000 := createUPDServer(7000)
	defer conn6666.Close()
	defer conn6667.Close()
	defer conn7000.Close()
	receiveData := make(chan ReceiveData)
	go Receive(conn6666, receiveData)
	go Receive(conn6667, receiveData)
	go Receive(conn7000, receiveData)

	for {
		select {
		case data := <-receiveData:
			ProcessData(data)
		}
	}
}

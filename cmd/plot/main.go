package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"image/color"
	"log"
	"math"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"gonum.org/v1/plot"
	"gonum.org/v1/plot/plotter"
	"gonum.org/v1/plot/vg"
)

// RecordType constants
type RecordType int

const (
	TypeA RecordType = iota
	TypeTXT
)

// Bucket holds the counts for a 10-minute interval
type Bucket struct {
	StartTime time.Time
	Counts    map[RecordType]float64
}

// HourlyStats helps us aggregate for the table
type HourlyStats struct {
	Hour     int
	CountA   int
	CountTXT int
}

func main() {
	// 1. Parse Arguments
	pcapFile := flag.String("file", "", "Path to pcap/pcapng file")
	srcIP := flag.String("ip", "", "Source IP address to filter")
	domain := flag.String("domain", "", "Target domain (matches subdomains too)")
	outputChart := flag.String("chart", "dns_flow.png", "Output chart filename")
	outputCSV := flag.String("csv", "dns_stats.csv", "Output CSV filename")
	flag.Parse()

	if *pcapFile == "" || *srcIP == "" || *domain == "" {
		fmt.Println("Usage: go run main.go -file <trace.pcap> -ip <1.2.3.4> -domain <example.com>")
		os.Exit(1)
	}

	targetIP := net.ParseIP(*srcIP)
	if targetIP == nil {
		log.Fatal("Invalid IP address format")
	}

	// 2. Open PCAP File
	handle, err := pcap.OpenOffline(*pcapFile)
	if err != nil {
		log.Fatalf("Error opening pcap file: %v", err)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	// Data storage: Map of BucketIndex -> Bucket Data
	buckets := make(map[int]*Bucket)

	var firstPacketTime time.Time
	isFirstPacket := true

	fmt.Printf("Analyzing %s for DNS queries (A, TXT) from %s matching *.%s...\n", *pcapFile, *srcIP, *domain)

	// 3. Process Packets
	for packet := range packetSource.Packets() {
		ts := packet.Metadata().Timestamp
		if isFirstPacket {
			firstPacketTime = ts
			isFirstPacket = false
		}

		// Calculate 10-minute bucket index
		duration := ts.Sub(firstPacketTime)
		bucketIndex := int(duration.Minutes() / 10)

		if _, ok := buckets[bucketIndex]; !ok {
			buckets[bucketIndex] = &Bucket{
				StartTime: firstPacketTime.Add(time.Duration(bucketIndex) * 10 * time.Minute),
				Counts:    map[RecordType]float64{TypeA: 0, TypeTXT: 0},
			}
		}

		// Verify IP Layer
		ipLayer := packet.Layer(layers.LayerTypeIPv4)
		if ipLayer == nil {
			ipLayer = packet.Layer(layers.LayerTypeIPv6)
		}
		if ipLayer == nil {
			continue
		}

		// Check Source IP match
		var packetSrcIP net.IP
		switch v := ipLayer.(type) {
		case *layers.IPv4:
			packetSrcIP = v.SrcIP
		case *layers.IPv6:
			packetSrcIP = v.SrcIP
		}

		if !packetSrcIP.Equal(targetIP) {
			continue
		}

		// Verify DNS Layer
		dnsLayer := packet.Layer(layers.LayerTypeDNS)
		if dnsLayer == nil {
			continue
		}
		dns, _ := dnsLayer.(*layers.DNS)

		if dns.QR {
			continue // Skip responses
		}

		// Check Questions
		for _, q := range dns.Questions {
			qName := string(q.Name)
			normalizedQName := strings.TrimRight(qName, ".")
			normalizedTarget := strings.TrimRight(*domain, ".")

			if strings.HasSuffix(normalizedQName, normalizedTarget) {
				switch q.Type {
				case layers.DNSTypeA:
					buckets[bucketIndex].Counts[TypeA]++
				case layers.DNSTypeTXT:
					buckets[bucketIndex].Counts[TypeTXT]++
				}
			}
		}
	}

	// 4. Generate Outputs
	createLogPlot(buckets, *outputChart)
	createCSV(buckets, *outputCSV)

	fmt.Printf("Done.\nChart saved to: %s\nCSV saved to: %s\n", *outputChart, *outputCSV)
}

// createLogPlot generates the bar chart using pre-calculated Log10 values
func createLogPlot(buckets map[int]*Bucket, filename string) {
	p := plot.New()

	p.Title.Text = "DNS Query Flow (Log Scale)"
	p.X.Label.Text = "Time (Hours)"
	p.Y.Label.Text = "Query Count"

	maxIndex := 0
	maxLogVal := 0.0 // Track max value to ensure scale fits

	for k := range buckets {
		if k > maxIndex {
			maxIndex = k
		}
	}

	// Prepare data
	dataA := make(plotter.Values, maxIndex+1)
	dataTXT := make(plotter.Values, maxIndex+1)

	for i := 0; i <= maxIndex; i++ {
		// Default to 0
		a := 0.0
		txt := 0.0

		if b, ok := buckets[i]; ok {
			a = b.Counts[TypeA]
			txt = b.Counts[TypeTXT]
		}

		// Apply Log10 logic for VISUALIZATION only
		if a > 0 {
			val := math.Log10(a)
			if val < 0.1 {
				val = 0.1
			}
			dataA[i] = val
			if val > maxLogVal {
				maxLogVal = val
			}
		} else {
			dataA[i] = 0
		}

		if txt > 0 {
			val := math.Log10(txt)
			if val < 0.1 {
				val = 0.1
			}
			dataTXT[i] = val
			if val > maxLogVal {
				maxLogVal = val
			}
		} else {
			dataTXT[i] = 0
		}
	}

	w := vg.Points(3) // Bar width

	// A Records (Red)
	barsA, _ := plotter.NewBarChart(dataA, w)
	barsA.LineStyle.Width = vg.Length(0)
	barsA.Color = color.RGBA{R: 255, G: 0, B: 0, A: 255}
	barsA.Offset = -w / 2

	// TXT Records (Blue)
	barsTXT, _ := plotter.NewBarChart(dataTXT, w)
	barsTXT.LineStyle.Width = vg.Length(0)
	barsTXT.Color = color.RGBA{R: 0, G: 0, B: 255, A: 255}
	barsTXT.Offset = w / 2

	p.Add(barsA, barsTXT)

	// Apply Custom Tickers
	p.X.Tick.Marker = HourTicker{}
	p.Y.Tick.Marker = LogTicker{}

	// Force Y Axis to cover at least up to 1000 (Log10(1000) = 3)
	// If actual data is higher, use that.
	targetMax := 3.0 // 1000
	if maxLogVal > targetMax {
		targetMax = math.Ceil(maxLogVal)
	}
	p.Y.Max = targetMax
	p.Y.Min = 0

	p.Legend.Add("A Records", barsA)
	p.Legend.Add("TXT Records", barsTXT)
	p.Legend.Top = true

	// Save wide image
	if err := p.Save(20*vg.Inch, 8*vg.Inch, filename); err != nil {
		log.Fatalf("Could not save plot: %v", err)
	}
}

// HourTicker customizes the X axis to show 1h, 2h, etc.
type HourTicker struct{}

func (h HourTicker) Ticks(min, max float64) []plot.Tick {
	var ticks []plot.Tick
	// 6 buckets = 1 hour
	for i := 0.0; i <= max; i += 6.0 {
		hour := int(i / 6)
		if i >= min {
			ticks = append(ticks, plot.Tick{
				Value: i,
				Label: fmt.Sprintf("%dh", hour),
			})
		}
	}
	return ticks
}

// LogTicker customizes the Y axis to show 1, 10, 100, 1k
// It also adds minor ticks for values like 2, 3, 20, 30 etc.
type LogTicker struct{}

func (l LogTicker) Ticks(min, max float64) []plot.Tick {
	var ticks []plot.Tick

	startPow := int(math.Floor(min))
	endPow := int(math.Ceil(max))

	for i := startPow; i <= endPow; i++ {
		// For every power of 10, we also want 2x, 3x... 9x
		for k := 1; k <= 9; k++ {
			// Real value e.g. 100, 200, 300...
			realVal := float64(k) * math.Pow(10, float64(i))

			// The position on the chart is Log10(realVal)
			plotVal := math.Log10(realVal)

			if plotVal < min || plotVal > max {
				continue
			}

			t := plot.Tick{Value: plotVal}

			// Only Label the "1s" (1, 10, 100, 1000)
			if k == 1 {
				if realVal >= 1000000 {
					t.Label = fmt.Sprintf("%dM", int(realVal)/1000000)
				} else if realVal >= 1000 {
					t.Label = fmt.Sprintf("%dk", int(realVal)/1000)
				} else {
					t.Label = fmt.Sprintf("%d", int(realVal))
				}
			}
			// Gonum draws a tick line for empty labels automatically
			// so k=2..9 will get tick lines but no text.

			ticks = append(ticks, t)
		}
	}
	return ticks
}

// createCSV writes the hourly stats to a standard CSV file
func createCSV(buckets map[int]*Bucket, filename string) {
	hourly := make(map[int]*HourlyStats)
	maxIndex := 0
	for k := range buckets {
		if k > maxIndex {
			maxIndex = k
		}
	}

	totalHours := (maxIndex / 6) + 1
	totalA := 0
	totalTXT := 0

	for h := 0; h <= totalHours; h++ {
		hourly[h] = &HourlyStats{Hour: h + 1}
		for b := 0; b < 6; b++ {
			bucketIdx := (h * 6) + b
			if bucket, ok := buckets[bucketIdx]; ok {
				a := int(bucket.Counts[TypeA])
				txt := int(bucket.Counts[TypeTXT])
				hourly[h].CountA += a
				hourly[h].CountTXT += txt
				totalA += a
				totalTXT += txt
			}
		}
	}

	file, err := os.Create(filename)
	if err != nil {
		log.Fatalf("Could not create csv file: %v", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	writer.Write([]string{"Hour", "A Records", "TXT Records"})

	for h := 0; h <= totalHours; h++ {
		if h >= totalHours && hourly[h].CountA == 0 && hourly[h].CountTXT == 0 {
			continue
		}
		row := []string{
			fmt.Sprintf("%d", hourly[h].Hour),
			fmt.Sprintf("%d", hourly[h].CountA),
			fmt.Sprintf("%d", hourly[h].CountTXT),
		}
		writer.Write(row)
	}
	writer.Write([]string{"TOTAL", fmt.Sprintf("%d", totalA), fmt.Sprintf("%d", totalTXT)})
}

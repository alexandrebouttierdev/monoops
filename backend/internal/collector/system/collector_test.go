package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"monoops/backend/internal/domain"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	netstat "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/sensors"
)

func TestCollectReturnsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := New().Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context cancellation", err)
	}
}

func TestAppendCounterRatesCalculatesAndSkipsResets(t *testing.T) {
	start := time.Unix(100, 0)
	collector := &Collector{
		previousAt: start,
		previousNet: map[string]netstat.IOCountersStat{
			"eth0": {Name: "eth0", BytesRecv: 100, BytesSent: 300},
		},
		previousDisk: map[string]disk.IOCountersStat{
			"sda": {ReadCount: 10, ReadTime: 40, WriteCount: 5, WriteTime: 30},
		},
	}
	values := make(map[string]float64)
	collector.appendCounterRates(
		start.Add(2*time.Second),
		[]netstat.IOCountersStat{{Name: "eth0", BytesRecv: 300, BytesSent: 100}},
		map[string]disk.IOCountersStat{
			"sda": {ReadCount: 12, ReadTime: 46, WriteCount: 8, WriteTime: 36},
		},
		func(name string, value float64, _ string, _ map[string]string) { values[name] = value },
	)
	for name, want := range map[string]float64{
		"network.rx_bytes_per_second": 100,
		"disk.read_iops":              1,
		"disk.read_latency_ms":        3,
		"disk.write_iops":             1.5,
		"disk.write_latency_ms":       2,
	} {
		if got := values[name]; got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if _, ok := values["network.tx_bytes_per_second"]; ok {
		t.Fatal("counter reset should not create a transmit rate")
	}
}

func TestCPUUsagePercentCountsIowaitAsIdle(t *testing.T) {
	previous := cpu.TimesStat{User: 100, System: 50, Idle: 800, Iowait: 50}
	current := cpu.TimesStat{User: 130, System: 60, Idle: 850, Iowait: 60}
	// Δtotal = 30+10+50+10 = 100, Δidle = 50+10 = 60 → 40 %.
	got, ok := cpuUsagePercent(previous, current)
	if !ok || got != 40 {
		t.Fatalf("cpuUsagePercent = (%v, %v), want (40, true)", got, ok)
	}
	if _, ok := cpuUsagePercent(current, current); ok {
		t.Fatal("a zero interval must not produce a CPU percentage")
	}
	if _, ok := cpuUsagePercent(current, previous); ok {
		t.Fatal("decreasing counters must not produce a CPU percentage")
	}
}

func TestAppendCPUUsageNeedsTwoCycles(t *testing.T) {
	collector := New()
	values := make(map[string]float64)
	record := func(name string, value float64, _ string, labels map[string]string) {
		values[name+"/"+labels["core"]] = value
	}
	collector.appendCPUUsage([]cpu.TimesStat{
		{CPU: "cpu-total", User: 10, Idle: 90},
		{CPU: "cpu0", User: 5, Idle: 45},
	}, record)
	if len(values) != 0 {
		t.Fatalf("first cycle produced %v, want no CPU sample", values)
	}
	collector.appendCPUUsage([]cpu.TimesStat{
		{CPU: "cpu-total", User: 30, Idle: 170},
		{CPU: "cpu0", User: 15, Idle: 85},
	}, record)
	if values["cpu.percent/all"] != 20 || values["cpu.percent/0"] != 20 {
		t.Fatalf("second cycle = %v, want 20 %% for all and core 0", values)
	}
}

// Temperatures are read every minute, not at every cycle.
func TestCollectReadsTemperaturesEveryMinute(t *testing.T) {
	collector := New()
	reads := 0
	collector.temperatures = func(context.Context) ([]sensors.TemperatureStat, error) {
		reads++
		return []sensors.TemperatureStat{{SensorKey: "coretemp_core_0", Temperature: 50}}, nil
	}
	start := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	temperaturesAt := make([]int, 0)
	for cycle := range 13 {
		at := start.Add(time.Duration(cycle) * 10 * time.Second)
		// Ticks come a few milliseconds early or late.
		if cycle > 0 {
			at = at.Add(-5 * time.Millisecond)
		}
		collector.now = func() time.Time { return at }
		_, samples, err := collector.Collect(context.Background())
		if err != nil {
			t.Fatalf("collect: %v", err)
		}
		for _, sample := range samples {
			if sample.Name == domain.TemperatureMetric {
				temperaturesAt = append(temperaturesAt, cycle)
			}
		}
	}
	if want := []int{0, 6, 12}; !slices.Equal(temperaturesAt, want) || reads != 3 {
		t.Fatalf("temperatures in cycles %v (%d reads), want %v", temperaturesAt, reads, want)
	}
}

func TestSensorLabelsTellApartSensorsSharingAKey(t *testing.T) {
	readings := []sensors.TemperatureStat{
		{SensorKey: "dell_smm"}, {SensorKey: "nvme_composite"}, {SensorKey: "dell_smm"}, {SensorKey: "dell_smm"},
	}
	got := sensorLabels(readings)
	if want := []string{"dell_smm", "nvme_composite", "dell_smm_2", "dell_smm_3"}; !slices.Equal(got, want) {
		t.Fatalf("labels = %v, want %v", got, want)
	}
}

// fakeRoot writes the files of a machine under a directory, as a container
// sees them under its mount.
func fakeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCollectReadsTheMachineMountedElsewhere(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"etc/os-release":   "ID=debian\nVERSION_ID=\"13\"\n",
		"proc/stat":        "cpu  10 0 10 80 0 0 0 0 0 0\nbtime 1700000000\n",
		"proc/meminfo":     "MemTotal: 2048 kB\nMemFree: 1024 kB\nMemAvailable: 1536 kB\nBuffers: 0 kB\nCached: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
		"proc/uptime":      "100.00 100.00\n",
		"proc/loadavg":     "0.50 0.25 0.10 1/100 1234\n",
		"proc/filesystems": "\text4\n",
		// The volume of /srv is not mounted under the root: only its
		// directory is there.
		"proc/1/mountinfo": "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / /srv rw - ext4 /dev/sdb1 rw\n3 1 8:3 / /absent rw - ext4 /dev/sdc1 rw\n",
		"srv/file":         "",
	})
	info, samples, err := NewAt(root).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Distribution != "debian" || info.OSVersion != "13" || info.BootTime == nil || info.BootTime.Unix() != 1700000000 {
		t.Fatalf("host = %+v", info)
	}
	values := map[string]float64{}
	var volumes []string
	for _, sample := range samples {
		if len(sample.Labels) == 0 {
			values[sample.Name] = sample.Value
		}
		if sample.Name == "filesystem.total" {
			volumes = append(volumes, sample.Labels["mountpoint"])
		}
	}
	if values["memory.total"] != 2048*1024 || values["memory.available"] != 1536*1024 || values["cpu.load1"] != 0.5 {
		t.Errorf("samples = %v", values)
	}
	// The path shown is the one of the machine, and the volumes that cannot
	// be seen are left out rather than measured as their parent.
	if !slices.Equal(volumes, []string{"/"}) {
		t.Errorf("volumes = %v, want [/]", volumes)
	}
}

// LVM and encrypted disks are named by a link of /dev/mapper. In a container
// it is resolved under the mount, which must not show in the name.
func TestADiskHasTheSameNameInAContainer(t *testing.T) {
	root := fakeRoot(t, map[string]string{
		"proc/filesystems":   "\text4\n",
		"proc/1/mountinfo":   "1 0 253:0 / / rw - ext4 /dev/mapper/vg-root rw\n",
		"proc/stat":          "cpu  10 0 10 80 0 0 0 0 0 0\nbtime 1700000000\n",
		"proc/uptime":        "100.00 100.00\n",
		"dev/dm-0":           "",
		"dev/mapper/control": "",
	})
	if err := os.Symlink("../dm-0", filepath.Join(root, "dev/mapper/vg-root")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "host")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	for _, mounted := range []string{root, link} {
		_, samples, err := NewAt(mounted).Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var devices []string
		for _, sample := range samples {
			if sample.Name == "filesystem.total" {
				devices = append(devices, sample.Labels["device"])
			}
		}
		if !slices.Equal(devices, []string{"/dev/dm-0"}) {
			t.Errorf("devices = %v, want the name on the machine", devices)
		}
	}
}

func TestMountPathNeedsAMountInAContainer(t *testing.T) {
	native := New()
	if path, visible := native.mountPath("/srv"); path != "/srv" || !visible {
		t.Errorf("native: %q, %v", path, visible)
	}
	// /proc is a mount of its own on every Linux system.
	elsewhere := &Collector{root: "/."}
	if path, visible := elsewhere.mountPath("/proc"); path != "/proc" || !visible {
		t.Errorf("mounted: %q, %v", path, visible)
	}
	if _, visible := elsewhere.mountPath("/proc/self"); visible {
		t.Error("a directory that is not a mount was measured")
	}
	if _, visible := elsewhere.mountPath("/does-not-exist"); visible {
		t.Error("a missing directory was measured")
	}
}

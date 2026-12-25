// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/alecthomas/kingpin/v2"
	"github.com/prometheus/client_golang/prometheus"
	versioncollector "github.com/prometheus/client_golang/prometheus/collectors/version"
	"github.com/prometheus/common/promslog"
	promslogflag "github.com/prometheus/common/promslog/flag"
	"github.com/prometheus/common/version"
	webflag "github.com/prometheus/exporter-toolkit/web/kingpinflag"

	"github.com/prometheus/alertmanager/api"
	"github.com/prometheus/alertmanager/app"
	"github.com/prometheus/alertmanager/cluster"
	"github.com/prometheus/alertmanager/featurecontrol"
	"github.com/prometheus/alertmanager/matcher/compat"
)

func main() {
	os.Exit(run())
}

func run() int {
	if os.Getenv("DEBUG") != "" {
		runtime.SetBlockProfileRate(20)
		runtime.SetMutexProfileFraction(20)
	}

	var (
		qualificationSet                  bool
		qualificationDir                  = kingpin.Flag("oscar.qualification-dir", "Read-only private VMAlert enrollment directory.").IsSetByUser(&qualificationSet).String()
		dynamicQualification              = kingpin.Flag("oscar.dynamic-qualification-address", "Bind the enrolled receiver to the sole private IPv4 of a single-interface container.").Bool()
		initializeQualification           = kingpin.Flag("oscar.initialize-qualification", "Initialize an empty fenced wait volume and exit.").Bool()
		configFile                        = kingpin.Flag("config.file", "Alertmanager configuration file name.").Default("alertmanager.yml").String()
		dataDir                           = kingpin.Flag("storage.path", "Base path for data storage.").Default("data/").String()
		oscarInhibitionObservations       = kingpin.Flag("oscar.inhibition-observations", "Enable best-effort bounded native inhibition observations.").Bool()
		oscarInhibitionObservationURL     = kingpin.Flag("oscar.inhibition-observation-url", "Fixed owner-service inhibition observation endpoint.").String()
		oscarInhibitionObservationKeyFile = kingpin.Flag("oscar.inhibition-observation-key-file", "Dedicated inhibition observation credential file.").String()
		oscarPersistenceKeyFile           = kingpin.Flag("oscar.persistence-key-file", "Dedicated OSCAR native persistence publisher credential file.").String()
		oscarInhibitionKeyFile            = kingpin.Flag("oscar.inhibition-key-file", "Dedicated OSCAR managed inhibition service credential file.").String()
		oscarConversionKeys               = kingpin.Flag("oscar.conversion-ingress-key", "Confined producer/key-id:secret-file admission binding; repeat for each actor.").Strings()
		actionEnabled                     = kingpin.Flag("oscar.native-actions", "Enable the version-gated native action owner.").Bool()
		actionScheme                      = kingpin.Flag("oscar.action-store-scheme", "Internal transport to the native action journal.").Default("https").Enum("http", "https")
		actionCA                          = kingpin.Flag("oscar.action-store-ca-file", "CA of the private action journal.").String()
		actionKey                         = kingpin.Flag("oscar.action-owner-key-file", "Private action journal credential.").String()
		actionOperator                    = kingpin.Flag("oscar.action-operator-key-file", "Middleware operator assertion verification key.").String()
		actionPolicy                      = kingpin.Flag("oscar.action-policy-key-file", "Middleware policy assertion verification key.").String()
		actionMaxEpisodes                 = kingpin.Flag("oscar.action-max-episodes", "Resident native episode slots; also caps detached direct entries and in-flight manual sources. Idle slots are evicted past it.").Default("65536").Int()
		actionMaxHandoffs                 = kingpin.Flag("oscar.action-max-handoffs", "Queued native lifecycle hand-offs above which new enrollments are retried instead of evicting a resident. Hand-offs are never dropped for capacity.").Default("65536").Int()
		actionMaxConns                    = kingpin.Flag("oscar.action-store-max-conns", "Maximum concurrent delivery and recovery connections to the native action journal. Lease renewal uses its own two connections. The default keeps two in-flight calls per OSCAR alertmanager API worker at the tested eight workers.").Default(strconv.Itoa(api.DefaultActionMaxConns)).Int()
		actionTimeout                     = kingpin.Flag("oscar.action-store-timeout", "Timeout of each native action journal delivery or recovery call, including the wait for a pooled connection.").Default(api.DefaultActionTimeout.String()).Duration()
		managedOwnerScheme                = kingpin.Flag("oscar.managed-owner-scheme", "Configured internal transport to the private managed receiver owner.").Default("https").Enum("http", "https")
		managedOwnerCA                    = kingpin.Flag("oscar.managed-owner-ca-file", "CA of the private managed receiver owner.").String()
		managedOwnerKey                   = kingpin.Flag("oscar.managed-owner-key-file", "Distinct managed receiver owner credential.").String()
		oscarConversionCallbackKey        = kingpin.Flag("oscar.conversion-callback-key-file", "Expected native callback credential for conversion admission readiness.").String()
		oscarSilenceKeyFile               = kingpin.Flag("oscar.silence-mutation-key-file", "OSCAR secret file required for native silence writes.").String()
		retention                         = kingpin.Flag("data.retention", "How long to keep data for.").Default("120h").Duration()
		maintenanceInterval               = kingpin.Flag("data.maintenance-interval", "Interval between garbage collection and snapshotting to disk of the silences and the notification logs.").Default("15m").Duration()
		maxSilences                       = kingpin.Flag("silences.max-silences", "Maximum number of silences, including expired silences. If negative or zero, no limit is set.").Default("0").Int()
		maxSilenceSizeBytes               = kingpin.Flag("silences.max-silence-size-bytes", "Maximum silence size in bytes. If negative or zero, no limit is set.").Default("0").Int()
		silenceLogging                    = kingpin.Flag("log.silences", "Enable logging silences. If it is enabled, the status change of silence will be logged").Bool()
		alertGCInterval                   = kingpin.Flag("alerts.gc-interval", "Interval between alert GC.").Default("30m").Duration()
		perAlertNameLimit                 = kingpin.Flag("alerts.per-alertname-limit", "Maximum number of alerts per alertname. If negative or zero, no limit is set.").Default("0").Int()
		dispatchMaintenanceInterval       = kingpin.Flag("dispatch.maintenance-interval", "Interval between maintenance of aggregation groups in the dispatcher.").Default("30s").Duration()
		dispatchStartDelay                = kingpin.Flag("dispatch.start-delay", "Minimum amount of time to wait before dispatching alerts. This option should be synced with value of --rules.alert.resend-delay on Prometheus.").Default("0s").Duration()

		webConfig                  = webflag.AddFlags(kingpin.CommandLine, ":9093")
		externalURL                = kingpin.Flag("web.external-url", "The URL under which Alertmanager is externally reachable (for example, if Alertmanager is served via a reverse proxy). Used for generating relative and absolute links back to Alertmanager itself. If the URL has a path portion, it will be used to prefix all HTTP endpoints served by Alertmanager. If omitted, relevant URL components will be derived automatically.").String()
		routePrefix                = kingpin.Flag("web.route-prefix", "Prefix for the internal routes of web endpoints. Defaults to path of --web.external-url.").String()
		corsOrigin                 = kingpin.Flag("web.cors.origin", `Regex for CORS origin. It is fully anchored, so it must match the whole origin including scheme and port, and dots must be escaped. Browser pages from matching origins may call the API. Example: 'https?://(domain1|domain2)\.com'. If empty, no CORS headers are sent.`).String()
		getConcurrency             = kingpin.Flag("web.get-concurrency", "Maximum number of GET requests processed concurrently. If negative or zero, the limit is GOMAXPROC or 8, whichever is larger.").Default("0").Int()
		httpTimeout                = kingpin.Flag("web.timeout", "Timeout for HTTP requests. If negative or zero, no timeout is set.").Default("0").Duration()
		connectUnaryConcurrency    = kingpin.Flag("api.connect.unary-concurrency", "[EXPERIMENTAL] Maximum number of Connect unary RPCs processed concurrently. If negative or zero, the limit uses --web.get-concurrency.").Default("0").Int()
		connectStreamConcurrency   = kingpin.Flag("api.connect.stream-concurrency", "[EXPERIMENTAL] Maximum number of Connect streams processed concurrently. If negative or zero, the limit uses --web.get-concurrency.").Default("0").Int()
		connectUnaryTimeout        = kingpin.Flag("api.connect.unary-timeout", "[EXPERIMENTAL] Timeout for Connect unary RPCs, including request reads. Zero uses --web.timeout. A negative value disables the Connect unary timeout.").Default("0").Duration()
		connectStreamIdleTimeout   = kingpin.Flag("api.connect.stream-idle-timeout", "[EXPERIMENTAL] Maximum time between messages on a Connect stream. If zero or negative, no idle timeout is set.").Default("0").Duration()
		connectStreamLifetime      = kingpin.Flag("api.connect.stream-lifetime", "[EXPERIMENTAL] Maximum lifetime of a Connect stream. If zero or negative, no lifetime limit is set.").Default("0").Duration()
		connectReadMaxBytes        = kingpin.Flag("api.connect.read-max-bytes", "[EXPERIMENTAL] Maximum size of each incoming Connect protobuf message. If zero or negative, no limit is set.").Default("0").Int()
		connectSendMaxBytes        = kingpin.Flag("api.connect.send-max-bytes", "[EXPERIMENTAL] Maximum size of each outgoing Connect protobuf message. If zero or negative, no limit is set.").Default("0").Int()
		connectMaxRequestBodyBytes = kingpin.Flag("api.connect.max-request-body-bytes", "[EXPERIMENTAL] Maximum wire size of a Connect unary request body. If zero or negative, no limit is set.").Default("0").Int64()

		memlimitEnable = kingpin.Flag("auto-gomemlimit", "Automatically set GOMEMLIMIT to match Linux container or system memory limit").
				Default("false").Bool()
		memlimitRatio = kingpin.Flag("auto-gomemlimit.ratio", "The ratio of reserved GOMEMLIMIT memory to the detected maximum container or system memory.").
				Default("0.9").Float64()
		memlimitRefreshInterval = kingpin.Flag("auto-gomemlimit.refresh-interval", "Interval at which to re-detect the container or system memory limit and update GOMEMLIMIT accordingly. Useful when the limit can change at runtime, e.g. with a Vertical Pod Autoscaler. Set to 0 to detect the limit only once at startup. Note that a downward change in the limit can cause a temporary increase in garbage collection activity. Only used when --auto-gomemlimit is set.").
					Default("0s").Duration()

		clusterBindAddr = kingpin.Flag("cluster.listen-address", "Listen address for cluster. Set to empty string to disable HA mode.").
				Default(app.DefaultClusterAddr).String()
		clusterAdvertiseAddr   = kingpin.Flag("cluster.advertise-address", "Explicit address to advertise in cluster.").String()
		clusterPeerName        = kingpin.Flag("cluster.peer-name", "Explicit name of the peer, rather than generating a random one").Default("").String()
		peers                  = kingpin.Flag("cluster.peer", "Initial peers (may be repeated).").Strings()
		peerTimeout            = kingpin.Flag("cluster.peer-timeout", "Time to wait between peers to send notifications.").Default("15s").Duration()
		peersResolveTimeout    = kingpin.Flag("cluster.peers-resolve-timeout", "Time to resolve peers.").Default(cluster.DefaultResolvePeersTimeout.String()).Duration()
		gossipInterval         = kingpin.Flag("cluster.gossip-interval", "Interval between sending gossip messages. By lowering this value (more frequent) gossip messages are propagated across the cluster more quickly at the expense of increased bandwidth.").Default(cluster.DefaultGossipInterval.String()).Duration()
		pushPullInterval       = kingpin.Flag("cluster.pushpull-interval", "Interval for gossip state syncs. Setting this interval lower (more frequent) will increase convergence speeds across larger clusters at the expense of increased bandwidth usage.").Default(cluster.DefaultPushPullInterval.String()).Duration()
		tcpTimeout             = kingpin.Flag("cluster.tcp-timeout", "Timeout for establishing a stream connection with a remote node for a full state sync, and for stream read and write operations.").Default(cluster.DefaultTCPTimeout.String()).Duration()
		probeTimeout           = kingpin.Flag("cluster.probe-timeout", "Timeout to wait for an ack from a probed node before assuming it is unhealthy. This should be set to 99-percentile of RTT (round-trip time) on your network.").Default(cluster.DefaultProbeTimeout.String()).Duration()
		probeInterval          = kingpin.Flag("cluster.probe-interval", "Interval between random node probes. Setting this lower (more frequent) will cause the cluster to detect failed nodes more quickly at the expense of increased bandwidth usage.").Default(cluster.DefaultProbeInterval.String()).Duration()
		settleTimeout          = kingpin.Flag("cluster.settle-timeout", "Maximum time to wait for cluster connections to settle before evaluating notifications.").Default(cluster.DefaultPushPullInterval.String()).Duration()
		reconnectInterval      = kingpin.Flag("cluster.reconnect-interval", "Interval between attempting to reconnect to lost peers.").Default(cluster.DefaultReconnectInterval.String()).Duration()
		peerReconnectTimeout   = kingpin.Flag("cluster.reconnect-timeout", "Length of time to attempt to reconnect to a lost peer.").Default(cluster.DefaultReconnectTimeout.String()).Duration()
		tlsConfigFile          = kingpin.Flag("cluster.tls-config", "[EXPERIMENTAL] Path to config yaml file that can enable mutual TLS within the gossip protocol.").Default("").String()
		allowInsecureAdvertise = kingpin.Flag("cluster.allow-insecure-public-advertise-address-discovery", "[EXPERIMENTAL] Allow alertmanager to discover and listen on a public IP address.").Bool()
		label                  = kingpin.Flag("cluster.label", "The cluster label is an optional string to include on each packet and stream. It uniquely identifies the cluster and prevents cross-communication issues when sending gossip messages.").Default("").String()
		featureFlags           = kingpin.Flag("enable-feature", fmt.Sprintf("Comma-separated experimental features to enable. Valid options: %s", strings.Join(featurecontrol.AllowedFlags, ", "))).Default("").String()
	)

	promslogConfig := promslog.Config{}
	promslogflag.AddFlags(kingpin.CommandLine, &promslogConfig)
	kingpin.CommandLine.UsageWriter(os.Stdout)
	kingpin.Version(version.Print("alertmanager"))
	kingpin.CommandLine.GetFlag("help").Short('h')
	kingpin.Parse()
	ceiling := os.Getenv("NATIVE_QUALIFICATION_ALLOWED")
	if *dynamicQualification && (!qualificationSet || *initializeQualification) {
		fmt.Fprintln(os.Stderr, "dynamic qualification requires an enrolled runtime")
		return 1
	}
	if qualificationSet || *initializeQualification {
		if *qualificationDir == "" || *clusterBindAddr != "" || *oscarPersistenceKeyFile != "" {
			fmt.Fprintln(os.Stderr, "qualification requires an explicit directory, single owner and no legacy persistence")
			return 1
		}
		if *initializeQualification {
			if err := initializeWaits(*qualificationDir, *dataDir, ceiling); err != nil {
				return initializationFailure(os.Stderr, err)
			}
			return 0
		}
	}
	// An old OSCAR compose omits the key flag. Keep alert ingestion running,
	// while an explicitly empty key makes all silence mutations fail closed.
	oscarSilenceKey := []byte{}
	if *oscarSilenceKeyFile != "" {
		var keyErr error
		oscarSilenceKey, keyErr = readOscarSilenceMutationKey(*oscarSilenceKeyFile)
		if keyErr != nil {
			fmt.Fprintf(os.Stderr, "invalid OSCAR silence mutation key file: %v\n", keyErr)
			return 1
		}
	}

	var oscarPersistenceKey []byte
	if *oscarPersistenceKeyFile != "" {
		var keyErr error
		oscarPersistenceKey, keyErr = readOscarSilenceMutationKey(*oscarPersistenceKeyFile)
		if keyErr != nil {
			fmt.Fprintf(os.Stderr, "invalid OSCAR persistence key file: %v\n", keyErr)
			return 1
		}
	}
	oscarInhibitionKey := []byte{}
	if *oscarInhibitionKeyFile != "" {
		var keyErr error
		oscarInhibitionKey, keyErr = readOscarSilenceMutationKey(*oscarInhibitionKeyFile)
		if keyErr != nil {
			fmt.Fprintf(os.Stderr, "invalid OSCAR inhibition key file: %v\n", keyErr)
			return 1
		}
	}

	logger := promslog.New(&promslogConfig)

	prometheus.MustRegister(versioncollector.NewCollector("alertmanager"))

	ff, err := featurecontrol.NewFlags(logger, *featureFlags)
	if err != nil {
		logger.Error("error parsing the feature flag list", "err", err)
		return 1
	}
	conversionKeys := map[string][]byte{}
	for _, binding := range *oscarConversionKeys {
		name, path, ok := strings.Cut(binding, ":")
		parts := strings.Split(name, "/")
		if !ok || len(parts) != 2 || parts[1] != "v1" || (parts[0] != "webhook-order" && parts[0] != "smtpreceiver" && parts[0] != "webhookreceiver" && parts[0] != "trapreceiver" && parts[0] != "alertmanager-resolution") {
			logger.Error("invalid confined conversion admission binding")
			return 1
		}
		if _, duplicate := conversionKeys[name]; duplicate {
			logger.Error("duplicate conversion admission binding")
			return 1
		}
		key, err := readOscarSilenceMutationKey(path)
		if err != nil {
			logger.Error("conversion admission key unavailable")
			return 1
		}
		for _, other := range conversionKeys {
			if string(other) == string(key) {
				logger.Error("conversion admission keys must differ")
				return 1
			}
		}
		conversionKeys[name] = key
	}
	var conversionCallbackKey []byte
	if len(conversionKeys) > 1 || len(conversionKeys) == 1 && conversionKeys["webhook-order/v1"] == nil {
		var err error
		conversionCallbackKey, err = readOscarSilenceMutationKey(*oscarConversionCallbackKey)
		if err != nil {
			logger.Error("conversion callback key unavailable")
			return 1
		}
		for _, key := range conversionKeys {
			if string(key) == string(conversionCallbackKey) {
				logger.Error("conversion callback/admission keys must differ")
				return 1
			}
		}
	}
	compat.InitFromFlags(logger, ff)

	corsHandler, err := api.NewCORSHandler(*corsOrigin)
	if err != nil {
		logger.Error("error parsing --web.cors.origin", "err", err)
		return 1
	}

	if *memlimitEnable || ff.EnableAutoGOMEMLIMIT() {
		if *memlimitRatio <= 0.0 || *memlimitRatio > 1.0 {
			logger.Error("--auto-gomemlimit.ratio must be greater than 0 and less than or equal to 1.")
			return 1
		}
		if *memlimitRefreshInterval < 0 {
			logger.Error("--auto-gomemlimit.refresh-interval must not be negative.")
			return 1
		}

		if _, err := memlimit.SetGoMemLimitWithOpts(
			memlimit.WithRatio(*memlimitRatio),
			memlimit.WithRefreshInterval(*memlimitRefreshInterval),
			memlimit.WithProvider(
				memlimit.ApplyFallback(
					memlimit.FromCgroup,
					memlimit.FromSystem,
				),
			),
			memlimit.WithLogger(logger.With("component", "automemlimit")),
		); err != nil {
			logger.Warn("automemlimit", "msg", "Failed to set GOMEMLIMIT automatically", "err", err)
		}
	}

	// Translate OS signals into context cancellation (SIGINT/SIGTERM) and
	// reload events (SIGHUP). The app package no longer touches signals
	// directly so that it can be embedded in tests.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	reload := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-hup:
				select {
				case reload <- struct{}{}:
				default:
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	opts := app.Options{
		ConfigFile:                  *configFile,
		DataDir:                     *dataDir,
		Retention:                   *retention,
		MaintenanceInterval:         *maintenanceInterval,
		MaxSilences:                 *maxSilences,
		MaxSilenceSizeBytes:         *maxSilenceSizeBytes,
		SilenceLogging:              *silenceLogging,
		AlertGCInterval:             *alertGCInterval,
		PerAlertNameLimit:           *perAlertNameLimit,
		DispatchMaintenanceInterval: *dispatchMaintenanceInterval,
		DispatchStartDelay:          *dispatchStartDelay,

		WebConfig:                    webConfig,
		ExternalURL:                  *externalURL,
		RoutePrefix:                  *routePrefix,
		CORSHandler:                  corsHandler,
		GetConcurrency:               *getConcurrency,
		HTTPTimeout:                  *httpTimeout,
		ConnectUnaryConcurrency:      *connectUnaryConcurrency,
		ConnectStreamConcurrency:     *connectStreamConcurrency,
		ConnectUnaryTimeout:          *connectUnaryTimeout,
		ConnectStreamIdleTimeout:     *connectStreamIdleTimeout,
		ConnectStreamLifetime:        *connectStreamLifetime,
		ConnectReadMaxBytes:          *connectReadMaxBytes,
		ConnectSendMaxBytes:          *connectSendMaxBytes,
		ConnectMaxRequestBodyBytes:   *connectMaxRequestBodyBytes,
		SilenceMutationKey:           oscarSilenceKey,
		InhibitionKey:                oscarInhibitionKey,
		PersistenceKey:               oscarPersistenceKey,
		InhibitionObservations:       *oscarInhibitionObservations,
		InhibitionObservationURL:     *oscarInhibitionObservationURL,
		InhibitionObservationKeyFile: *oscarInhibitionObservationKeyFile,
		ActionOwner:                  api.ActionOwnerConfig{Enabled: *actionEnabled, Scheme: *actionScheme, CAFile: *actionCA, StoreKeyFile: *actionKey, OperatorKeyFile: *actionOperator, PolicyKeyFile: *actionPolicy, MaxEpisodes: *actionMaxEpisodes, MaxHandoffs: *actionMaxHandoffs, MaxConns: *actionMaxConns, Timeout: *actionTimeout},
		ManagedOwnerScheme:           *managedOwnerScheme,
		ManagedOwnerCA:               *managedOwnerCA, ManagedOwnerKeyFile: *managedOwnerKey,
		ConversionAdmissionKeys: conversionKeys,
		ConversionCallbackKey:   conversionCallbackKey,

		ClusterBindAddr:        *clusterBindAddr,
		ClusterAdvertiseAddr:   *clusterAdvertiseAddr,
		ClusterPeerName:        *clusterPeerName,
		Peers:                  *peers,
		PeerTimeout:            *peerTimeout,
		PeersResolveTimeout:    *peersResolveTimeout,
		GossipInterval:         *gossipInterval,
		PushPullInterval:       *pushPullInterval,
		TCPTimeout:             *tcpTimeout,
		ProbeTimeout:           *probeTimeout,
		ProbeInterval:          *probeInterval,
		SettleTimeout:          *settleTimeout,
		ReconnectInterval:      *reconnectInterval,
		PeerReconnectTimeout:   *peerReconnectTimeout,
		TLSConfigFile:          *tlsConfigFile,
		AllowInsecureAdvertise: *allowInsecureAdvertise,
		Label:                  *label,

		Logger:     logger,
		Registerer: prometheus.DefaultRegisterer,
		Flagger:    ff,
		Reload:     reload,
	}

	if qualificationSet {
		if err := configureWaits(&opts, *qualificationDir, ceiling, *dynamicQualification); err != nil {
			fmt.Fprintln(os.Stderr, "qualification startup refused: verify the retained volume, independent pins, private address and credentials")
			return 1
		}
	}
	if err := app.Run(ctx, opts); err != nil {
		logger.Error("alertmanager exited with error", "err", err)
		return 1
	}
	logger.Info("Received shutdown signal, exiting gracefully...")
	return 0
}

func readOscarSilenceMutationKey(path string) ([]byte, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key := []byte(strings.TrimSpace(string(contents)))
	if len(key) < 32 {
		return nil, fmt.Errorf("key must contain at least 32 bytes")
	}
	return key, nil
}

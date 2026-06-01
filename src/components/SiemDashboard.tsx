import { useEffect, useMemo, useRef, useState } from "react";
import { SidebarProvider } from "@/components/ui/sidebar";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { SecurityMetrics } from "./SecurityMetrics";
import { AlertsFeed } from "./AlertsFeed";
import { ThreatChart } from "./ThreatChart";
import {
  Shield,
  AlertTriangle,
  Activity,
  Database,
  Settings,
  Search,
  Bell,
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import LogsTable from "./recent-logs";
import { HeatmapChart } from "./heatmap-chart";
import { GeoMap } from "./GeoMap";
import { CountryThreatAnalytics } from "./CountryThreatAnalytics";
import { SecurityScoreGauge } from "./SecurityScoreGauge";
import { ThreatRecommendations } from "./ThreatRecommendations";
import { ThreatTrendPrediction } from "./ThreatTrendPrediction";
import { AuditLogPanel } from "./AuditLogPanel";
import { toast } from "@/hooks/use-toast";
import {
  getAuditEvents,
  recordAuditEvent,
  type AlertItem,
  type AuditEvent,
  type CountryThreatAnalytics as CountryThreatAnalyticsData,
  type SecurityScore,
} from "@/services/threatService";
import {
  exportAlertsCsv,
  exportLogsCsv,
  exportThreatDataCsv,
  generateThreatReportPdf,
} from "@/services/reportService";
import { useThreatData } from "@/contexts/ThreatDataContext";

const emptySecurityScore: SecurityScore = {
  value: 100,
  status: "Strong",
  averageSeverity: 0,
  criticalThreats: 0,
  recommendation: "No active threats detected.",
};

const emptyCountryAnalytics: CountryThreatAnalyticsData = {
  topAttackedCountries: [],
  topMaliciousSourceCountries: [],
  threatCountByCountry: [],
  severityScoreByCountry: [],
};

const formatLastUpdated = (timestamp?: string) => {
  if (!timestamp) return "--:--:--";
  return new Date(timestamp).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
};

const SiemDashboard = () => {
  const [activeView, setActiveView] = useState("dashboard");
  const { snapshot, warning, lastUpdated } = useThreatData();
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>(() =>
    getAuditEvents()
  );
  const [acknowledgedIds, setAcknowledgedIds] = useState<Set<string>>(
    () => new Set()
  );
  const notifiedCriticalThreats = useRef<Set<string>>(new Set());
  const lastWarningRef = useRef<string | null>(null);

  useEffect(() => {
    recordAuditEvent("dashboard_access", "Dashboard opened");
    setAuditEvents(getAuditEvents());

    const handleAuditEvent = () => setAuditEvents(getAuditEvents());
    window.addEventListener("siem:audit", handleAuditEvent);
    return () => window.removeEventListener("siem:audit", handleAuditEvent);
  }, []);

  useEffect(() => {
    if (!snapshot) return;

    const criticalThreat = snapshot.threats.find(
      (threat) => threat.severity === "Critical"
    );
    if (!criticalThreat) return;

    const notificationKey = `${criticalThreat.ipAddress}-${criticalThreat.lastReportedAt}`;
    if (notifiedCriticalThreats.current.has(notificationKey)) return;

    notifiedCriticalThreats.current.add(notificationKey);
    toast({
      variant: "destructive",
      title: "Critical Threat Detected",
      description: (
        <div className="space-y-1">
          <p>IP Address: {criticalThreat.ipAddress}</p>
          <p>Threat Score: {criticalThreat.score}%</p>
          <p>Threat Type: {criticalThreat.threatType}</p>
          <p>
            Timestamp: {new Date(criticalThreat.timestamp).toLocaleString()}
          </p>
        </div>
      ),
    });
  }, [snapshot]);

  useEffect(() => {
    if (!warning || warning === lastWarningRef.current) return;

    lastWarningRef.current = warning;
    toast({
      variant: "destructive",
      title: "Threat Data Refresh Warning",
      description: warning,
    });
  }, [warning]);

  const sidebarItems = useMemo(
    () => [
      { id: "dashboard", label: "Dashboard", icon: Activity },
      {
        id: "alerts",
        label: "Alerts",
        icon: AlertTriangle,
        badge: snapshot?.alerts.length ? String(snapshot.alerts.length) : "0",
      },
      { id: "heatmapChart", label: "Heatmap Chart", icon: Shield },
      { id: "logs", label: "Log Analysis", icon: Database },
      { id: "settings", label: "Settings", icon: Settings },
    ],
    [snapshot?.alerts.length]
  );

  const refreshAuditEvents = () => setAuditEvents(getAuditEvents());

  const handleGenerateReport = () => {
    if (!snapshot) return;
    generateThreatReportPdf(snapshot);
    recordAuditEvent(
      "report_generation",
      `Generated PDF report with ${snapshot.threats.length} threats`
    );
    refreshAuditEvents();
  };

  const handleExportLogs = () => {
    if (!snapshot) return;
    exportLogsCsv(snapshot.logs);
    recordAuditEvent("export_logs", `Exported ${snapshot.logs.length} logs`);
    refreshAuditEvents();
  };

  const handleExportAlerts = () => {
    if (!snapshot) return;
    exportAlertsCsv(snapshot.alerts);
    recordAuditEvent(
      "export_alerts",
      `Exported ${snapshot.alerts.length} alerts`
    );
    refreshAuditEvents();
  };

  const handleExportThreatData = () => {
    if (!snapshot) return;
    exportThreatDataCsv(snapshot.threats);
    recordAuditEvent(
      "export_threat_data",
      `Exported ${snapshot.threats.length} threat records`
    );
    refreshAuditEvents();
  };

  const handleAcknowledgeThreat = (alert: AlertItem) => {
    setAcknowledgedIds((current) => new Set(current).add(alert.id));
    recordAuditEvent(
      "threat_acknowledgment",
      `Acknowledged ${alert.severity} threat from ${alert.ipAddress}`
    );
    refreshAuditEvents();
  };

  const currentMetrics = snapshot?.metrics || [];
  const currentAlerts = snapshot?.alerts || [];
  const currentLogs = snapshot?.logs || [];
  const currentChartData = snapshot?.chartData || [];
  const currentHeatmapData = snapshot?.heatmapData || [];
  const currentRecommendations = snapshot?.recommendations || [];
  const currentTrendPrediction = snapshot?.trendPrediction || [];
  const currentCountryAnalytics =
    snapshot?.countryAnalytics || emptyCountryAnalytics;
  const currentSecurityScore = snapshot?.securityScore || emptySecurityScore;
  const mapThreats = snapshot?.threats || [];
  const attackFlows = snapshot?.attackFlows || [];

  return (
    <SidebarProvider>
      <div className="flex min-h-screen w-full bg-gradient-bg">
        {/* Sidebar */}
        <div className="w-64 bg-sidebar border-r border-sidebar-border">
          <div className="p-6">
            <div className="flex items-center gap-2 mb-8">
              <div className="w-8 h-8 bg-gradient-cyber rounded-lg flex items-center justify-center">
                <Shield className="w-5 h-5 text-primary-foreground" />
              </div>
              <h1 className="text-xl font-bold text-sidebar-foreground">
                SIEM Security
              </h1>
            </div>

            <nav className="space-y-2">
              {sidebarItems.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setActiveView(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2 rounded-md text-left transition-all ${
                    activeView === item.id
                      ? "bg-sidebar-accent text-sidebar-accent-foreground border border-primary/30 cyber-glow"
                      : "text-sidebar-foreground hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground"
                  }`}
                >
                  <item.icon className="w-4 h-4" />
                  <span>{item.label}</span>
                  {item.badge && (
                    <Badge variant="destructive" className="ml-auto text-xs">
                      {item.badge}
                    </Badge>
                  )}
                </button>
              ))}
            </nav>
          </div>
        </div>

        {/* Main Content */}
        <div className="flex-1 flex flex-col">
          {/* Header */}
          <header className="bg-card/50 backdrop-blur-sm border-b border-border p-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-2xl font-bold text-foreground capitalize">
                  {activeView}
                </h2>
                <p className="text-muted-foreground">
                  Real-time security monitoring and threat · Last Updated:{" "}
                  {formatLastUpdated(lastUpdated)}
                </p>
              </div>
              <div className="flex items-center gap-4">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                  <Input
                    placeholder="Search events..."
                    className="pl-10 w-64 bg-input/50 backdrop-blur-sm"
                  />
                </div>
                <Button variant="outline" size="icon" className="relative">
                  <Bell className="w-4 h-4" />
                  <div className="absolute -top-1 -right-1 w-3 h-3 bg-destructive rounded-full animate-pulse" />
                </Button>
              </div>
            </div>
          </header>

          {/* Dashboard Content */}
          <main className="flex-1 p-6 space-y-6 overflow-auto">
            {activeView === "dashboard" && (
              <div className="space-y-6">
                <Card className="p-4 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button onClick={handleGenerateReport}>
                      Generate Threat Report
                    </Button>
                    <Button variant="outline" onClick={handleExportLogs}>
                      Export Logs
                    </Button>
                    <Button variant="outline" onClick={handleExportAlerts}>
                      Export Alerts
                    </Button>
                    <Button variant="outline" onClick={handleExportThreatData}>
                      Export Threat Data
                    </Button>
                    <div className="ml-auto text-sm text-muted-foreground">
                      Last Updated: {formatLastUpdated(lastUpdated)}
                    </div>
                  </div>
                </Card>

                {/* Security Metrics */}
                <SecurityMetrics metrics={currentMetrics} />

                {/* Main Grid */}
                <div className="grid grid-cols-1 xl:grid-cols-1">
                  <GeoMap threats={mapThreats} attackFlows={attackFlows} />
                </div>

                <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                  <SecurityScoreGauge score={currentSecurityScore} />
                  <ThreatRecommendations
                    recommendations={currentRecommendations}
                  />
                </div>

                <CountryThreatAnalytics analytics={currentCountryAnalytics} />

                <div className="grid grid-cols-1 xl:grid-cols-1">
                  <LogsTable logs={currentLogs} />
                </div>

                {/* Threat Analysis Chart */}
                <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
                  <h3 className="text-lg font-semibold text-foreground mb-4">
                    Threat Analysis Timeline
                  </h3>
                  <ThreatChart data={currentChartData} />
                </Card>

                <ThreatTrendPrediction data={currentTrendPrediction} />
                <AuditLogPanel events={auditEvents} />
              </div>
            )}

            {activeView === "alerts" && (
              <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
                <h3 className="text-lg font-semibold text-foreground mb-4">
                  Security Alerts Management
                </h3>
                <AlertsFeed
                  expanded
                  alerts={currentAlerts}
                  acknowledgedIds={acknowledgedIds}
                  onAcknowledge={handleAcknowledgeThreat}
                />
              </Card>
            )}
            {activeView === "heatmapChart" && (
              <HeatmapChart data={currentHeatmapData} />
            )}
            {activeView === "logs" && <LogsTable logs={currentLogs} />}
            {activeView === "settings" && <AuditLogPanel events={auditEvents} />}
          </main>
        </div>
      </div>
    </SidebarProvider>
  );
};

export default SiemDashboard;

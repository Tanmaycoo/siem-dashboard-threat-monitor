import { jsPDF } from "jspdf";
import type {
  AlertItem,
  LogEvent,
  ThreatIntel,
  ThreatPredictionPoint,
  ThreatSnapshot,
} from "./threatService";

type CsvValue = string | number | boolean | null | undefined;
type CsvRow = Record<string, CsvValue>;

const formatFileDate = () =>
  new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);

const csvValue = (value: CsvValue) => {
  const text = String(value ?? "");
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }

  return text;
};

const downloadFile = (content: BlobPart, filename: string, type: string) => {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
};

const rowsToCsv = (rows: CsvRow[]) => {
  if (!rows.length) return "";

  const headers = Object.keys(rows[0]);
  const body = rows.map((row) =>
    headers.map((header) => csvValue(row[header])).join(",")
  );

  return [headers.join(","), ...body].join("\n");
};

export const exportLogsCsv = (logs: LogEvent[]) => {
  const rows: CsvRow[] = logs.map((log) => ({
    timestamp: log.timestamp,
    source_ip: log.source_ip,
    destination_ip: log.destination_ip,
    event_type: log.event_type,
    threat_type: log.threat_type,
    severity: log.severity,
    score: log.score,
    status: log.status,
    city: log.city,
    region: log.region,
    country: log.country,
  }));

  downloadFile(
    rowsToCsv(rows),
    `siem-logs-${formatFileDate()}.csv`,
    "text/csv;charset=utf-8"
  );
};

export const exportAlertsCsv = (alerts: AlertItem[]) => {
  const rows: CsvRow[] = alerts.map((alert) => ({
    timestamp: alert.timestamp,
    ip_address: alert.ipAddress,
    title: alert.title,
    threat_type: alert.threatType,
    severity: alert.severity,
    score: alert.score,
    city: alert.city,
    region: alert.region,
    country: alert.country,
  }));

  downloadFile(
    rowsToCsv(rows),
    `siem-alerts-${formatFileDate()}.csv`,
    "text/csv;charset=utf-8"
  );
};

export const exportThreatDataCsv = (threats: ThreatIntel[]) => {
  const rows: CsvRow[] = threats.map((threat) => ({
    timestamp: threat.timestamp,
    ip_address: threat.ipAddress,
    threat_type: threat.threatType,
    severity: threat.severity,
    score: threat.score,
    total_reports: threat.totalReports,
    distinct_users: threat.numDistinctUsers,
    city: threat.location.city,
    region: threat.location.region,
    country: threat.location.country,
    country_code: threat.location.countryCode,
    latitude: threat.location.latitude,
    longitude: threat.location.longitude,
    isp: threat.location.isp,
    organization: threat.location.organization,
    destination: threat.target.name,
    destination_country: threat.target.country,
  }));

  downloadFile(
    rowsToCsv(rows),
    `siem-threat-data-${formatFileDate()}.csv`,
    "text/csv;charset=utf-8"
  );
};

const truncate = (text: string, length: number) =>
  text.length > length ? `${text.slice(0, length - 1)}...` : text;

const drawPredictionChart = (
  doc: jsPDF,
  points: ThreatPredictionPoint[],
  x: number,
  y: number,
  width: number,
  height: number
) => {
  doc.setDrawColor(90, 90, 90);
  doc.rect(x, y, width, height);

  if (points.length < 2) {
    doc.setFontSize(9);
    doc.text("No chart data available", x + 12, y + 24);
    return;
  }

  const usableWidth = width - 24;
  const usableHeight = height - 24;
  const left = x + 12;
  const top = y + 12;

  doc.setFontSize(7);
  doc.text("100", x - 18, top + 3);
  doc.text("0", x - 10, top + usableHeight);

  const toPoint = (value: number, index: number) => ({
    px: left + (index / Math.max(points.length - 1, 1)) * usableWidth,
    py: top + usableHeight - (value / 100) * usableHeight,
  });

  const actualPoints = points
    .map((point, index) =>
      point.actual === null ? null : toPoint(point.actual, index)
    )
    .filter(Boolean) as Array<{ px: number; py: number }>;
  const predictedPoints = points
    .map((point, index) =>
      point.predicted === null ? null : toPoint(point.predicted, index)
    )
    .filter(Boolean) as Array<{ px: number; py: number }>;

  doc.setDrawColor(239, 68, 68);
  actualPoints.forEach((point, index) => {
    doc.circle(point.px, point.py, 1.8, "F");
    if (index > 0) {
      const previous = actualPoints[index - 1];
      doc.line(previous.px, previous.py, point.px, point.py);
    }
  });

  doc.setDrawColor(14, 165, 233);
  predictedPoints.forEach((point, index) => {
    doc.circle(point.px, point.py, 1.8, "F");
    if (index > 0) {
      const previous = predictedPoints[index - 1];
      doc.line(previous.px, previous.py, point.px, point.py);
    }
  });
};

export const generateThreatReportPdf = (snapshot: ThreatSnapshot) => {
  const doc = new jsPDF({ unit: "pt", format: "a4" });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 40;
  let y = 44;

  const ensureSpace = (space: number) => {
    if (y + space < pageHeight - margin) return;
    doc.addPage();
    y = margin;
  };

  const section = (title: string) => {
    ensureSpace(30);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(13);
    doc.text(title, margin, y);
    y += 18;
    doc.setFont("helvetica", "normal");
  };

  doc.setFont("helvetica", "bold");
  doc.setFontSize(18);
  doc.text("SIEM Threat Report", margin, y);
  y += 22;
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.text(`Generated: ${new Date().toLocaleString()}`, margin, y);
  y += 14;
  doc.text(`Dashboard Last Updated: ${new Date(snapshot.lastUpdated).toLocaleString()}`, margin, y);
  y += 22;

  section("Dashboard Metrics");
  const metricWidth = (pageWidth - margin * 2 - 24) / 4;
  snapshot.metrics.forEach((metric, index) => {
    const x = margin + index * (metricWidth + 8);
    doc.setDrawColor(210, 210, 210);
    doc.roundedRect(x, y, metricWidth, 54, 4, 4);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(9);
    doc.text(metric.title, x + 8, y + 18, { maxWidth: metricWidth - 16 });
    doc.setFontSize(14);
    doc.text(String(metric.value), x + 8, y + 40, { maxWidth: metricWidth - 16 });
  });
  y += 74;

  section("Security Score");
  doc.setFontSize(11);
  doc.text(
    `${snapshot.securityScore.value}/100 (${snapshot.securityScore.status})`,
    margin,
    y
  );
  y += 16;
  doc.setFontSize(9);
  doc.text(snapshot.securityScore.recommendation, margin, y, {
    maxWidth: pageWidth - margin * 2,
  });
  y += 26;

  section("Threat Trend Prediction");
  drawPredictionChart(
    doc,
    snapshot.trendPrediction,
    margin + 20,
    y,
    pageWidth - margin * 2 - 40,
    120
  );
  y += 142;

  section("Threat Summary");
  const severityCounts = snapshot.threats.reduce<Record<string, number>>(
    (acc, threat) => {
      acc[threat.severity] = (acc[threat.severity] || 0) + 1;
      return acc;
    },
    {}
  );
  doc.setFontSize(10);
  doc.text(
    `Total Threats: ${snapshot.threats.length} | Critical: ${
      severityCounts.Critical || 0
    } | High: ${severityCounts.High || 0} | Medium: ${
      severityCounts.Medium || 0
    } | Low: ${severityCounts.Low || 0}`,
    margin,
    y
  );
  y += 24;

  section("Top Threats");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(8);
  doc.text("IP Address", margin, y);
  doc.text("Severity", margin + 110, y);
  doc.text("Score", margin + 180, y);
  doc.text("Location", margin + 230, y);
  doc.text("Type", margin + 380, y);
  y += 10;
  doc.setFont("helvetica", "normal");

  snapshot.threats
    .slice()
    .sort((a, b) => b.score - a.score)
    .slice(0, 10)
    .forEach((threat) => {
      ensureSpace(18);
      doc.text(threat.ipAddress, margin, y);
      doc.text(threat.severity, margin + 110, y);
      doc.text(String(threat.score), margin + 180, y);
      doc.text(
        truncate(`${threat.location.city}, ${threat.location.country}`, 28),
        margin + 230,
        y
      );
      doc.text(truncate(threat.threatType, 24), margin + 380, y);
      y += 14;
    });

  y += 12;
  section("Country Analytics");
  snapshot.countryAnalytics.topMaliciousSourceCountries.slice(0, 6).forEach((row) => {
    ensureSpace(15);
    doc.setFontSize(9);
    doc.text(
      `${row.country}: ${row.threatCount} threats, avg severity ${row.averageSeverityScore}, critical ${row.criticalCount}`,
      margin,
      y,
      { maxWidth: pageWidth - margin * 2 }
    );
    y += 13;
  });

  y += 8;
  section("Recommendations");
  snapshot.recommendations.forEach((recommendation) => {
    ensureSpace(50);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(10);
    doc.text(`${recommendation.title} (${recommendation.sourceIp})`, margin, y);
    y += 13;
    doc.setFont("helvetica", "normal");
    recommendation.items.forEach((item) => {
      doc.text(`- ${item}`, margin + 10, y, {
        maxWidth: pageWidth - margin * 2 - 10,
      });
      y += 12;
    });
  });

  doc.save(`siem-threat-report-${formatFileDate()}.pdf`);
};

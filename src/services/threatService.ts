export type ThreatSeverity = "Low" | "Medium" | "High" | "Critical";

export type BadgeVariant =
  | "default"
  | "secondary"
  | "destructive"
  | "warning"
  | "outline";

export type AuditAction =
  | "dashboard_access"
  | "report_generation"
  | "export_logs"
  | "export_alerts"
  | "export_threat_data"
  | "threat_acknowledgment";

export interface ThreatLocation {
  ipAddress: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  latitude: number | null;
  longitude: number | null;
  flag: string;
  isp: string;
  organization: string;
}

export interface ThreatTarget {
  name: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  latitude: number;
  longitude: number;
  flag: string;
}

export interface ThreatIntel {
  id: string;
  ipAddress: string;
  score: number;
  totalReports: number;
  numDistinctUsers: number;
  lastReportedAt: string;
  timestamp: string;
  threatType: string;
  severity: ThreatSeverity;
  location: ThreatLocation;
  target: ThreatTarget;
  status: "success" | "fail";
  usageType: string;
  domain: string;
  recommendations: string[];
}

export interface SecurityMetric {
  title: string;
  value: string | number;
  icon: "alert" | "shield" | "activity" | "health";
  color: "destructive" | "success" | "primary";
  progress: number;
}

export interface AlertItem {
  id: string;
  title: string;
  location: string;
  ipAddress: string;
  score: number;
  severity: ThreatSeverity;
  threatType: string;
  timestamp: string;
  city: string;
  region: string;
  country: string;
  flag: string;
}

export interface LogEvent {
  id: string;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  event_type: string;
  status: "success" | "fail";
  score: number;
  severity: ThreatSeverity;
  threat_type: string;
  country: string;
  region: string;
  city: string;
  flag: string;
}

export interface ThreatChartPoint {
  time: string;
  threats: number;
  blocked: number;
}

export interface HeatmapPoint {
  hour: string;
  count: number;
  country: string;
}

export interface CountryThreatRow {
  country: string;
  countryCode: string;
  flag: string;
  threatCount: number;
  averageSeverityScore: number;
  criticalCount: number;
  maxSeverity: ThreatSeverity;
}

export interface CountryThreatAnalytics {
  topAttackedCountries: CountryThreatRow[];
  topMaliciousSourceCountries: CountryThreatRow[];
  threatCountByCountry: CountryThreatRow[];
  severityScoreByCountry: CountryThreatRow[];
}

export interface ThreatPredictionPoint {
  time: string;
  actual: number | null;
  predicted: number | null;
}

export interface SecurityScore {
  value: number;
  status: "Strong" | "Guarded" | "Elevated" | "At Risk";
  averageSeverity: number;
  criticalThreats: number;
  recommendation: string;
}

export interface RecommendationSet {
  severity: ThreatSeverity;
  title: string;
  sourceIp: string;
  items: string[];
}

export interface AttackFlow {
  id: string;
  source: ThreatLocation;
  target: ThreatTarget;
  severity: ThreatSeverity;
  score: number;
  threatType: string;
  timestamp: string;
}

export interface AuditEvent {
  id: string;
  action: AuditAction;
  actor: string;
  details: string;
  timestamp: string;
}

export interface ThreatSnapshot {
  threats: ThreatIntel[];
  metrics: SecurityMetric[];
  alerts: AlertItem[];
  logs: LogEvent[];
  chartData: ThreatChartPoint[];
  heatmapData: HeatmapPoint[];
  countryAnalytics: CountryThreatAnalytics;
  trendPrediction: ThreatPredictionPoint[];
  securityScore: SecurityScore;
  recommendations: RecommendationSet[];
  attackFlows: AttackFlow[];
  lastUpdated: string;
  fetchedAt: number;
  warning?: string;
}

interface AbuseIpDbBlacklistItem {
  ipAddress: string;
  abuseConfidenceScore: number;
  countryCode?: string;
  usageType?: string;
  isp?: string;
  domain?: string;
  totalReports?: number;
  numDistinctUsers?: number;
  lastReportedAt?: string;
}

interface AbuseIpDbResponse {
  data?: AbuseIpDbBlacklistItem[];
  errors?: Array<{
    status?: number;
    detail?: string;
  }>;
}

interface IpWhoIsResponse {
  success?: boolean;
  ip?: string;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  connection?: {
    isp?: string;
    org?: string;
  };
  message?: string;
}

interface CachedLocation {
  location: ThreatLocation;
  cachedAt: number;
}

const configuredSnapshotTtl = Number(
  import.meta.env.VITE_THREAT_REMOTE_REFRESH_MS ?? 5000
);
const SNAPSHOT_TTL_MS = Number.isFinite(configuredSnapshotTtl)
  ? Math.max(1000, configuredSnapshotTtl)
  : 5000;
const GEO_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const GEO_CACHE_KEY = "siem.ipGeoCache.v1";
const BLACKLIST_CACHE_KEY = "siem.abuseIpDbBlacklist.v1";
const AUDIT_LOG_KEY = "siem.auditLog.v1";
const severityRank: Record<ThreatSeverity, number> = {
  Low: 0,
  Medium: 1,
  High: 2,
  Critical: 3,
};

let snapshotCache: ThreatSnapshot | null = null;
let pendingSnapshotPromise: Promise<ThreatSnapshot> | null = null;
const pendingGeoRequests = new Map<string, Promise<ThreatLocation>>();

const fallbackBlacklist: AbuseIpDbBlacklistItem[] = [
  {
    ipAddress: "14.29.198.130",
    abuseConfidenceScore: 100,
    countryCode: "CN",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "China Telecom",
    domain: "chinatelecom.cn",
    totalReports: 342,
    numDistinctUsers: 89,
  },
  {
    ipAddress: "95.250.241.71",
    abuseConfidenceScore: 100,
    countryCode: "IT",
    usageType: "Fixed Line ISP",
    isp: "Telecom Italia",
    domain: "telecomitalia.it",
    totalReports: 217,
    numDistinctUsers: 63,
  },
  {
    ipAddress: "107.20.181.148",
    abuseConfidenceScore: 100,
    countryCode: "US",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "Amazon Technologies",
    domain: "amazonaws.com",
    totalReports: 191,
    numDistinctUsers: 51,
  },
  {
    ipAddress: "185.220.101.48",
    abuseConfidenceScore: 92,
    countryCode: "DE",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "Tor Exit Router",
    domain: "torservers.net",
    totalReports: 158,
    numDistinctUsers: 44,
  },
  {
    ipAddress: "45.148.10.242",
    abuseConfidenceScore: 87,
    countryCode: "NL",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "Hosting Provider",
    totalReports: 132,
    numDistinctUsers: 37,
  },
  {
    ipAddress: "103.145.12.88",
    abuseConfidenceScore: 76,
    countryCode: "IN",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "Cloud Hosting",
    totalReports: 96,
    numDistinctUsers: 28,
  },
  {
    ipAddress: "91.240.118.172",
    abuseConfidenceScore: 58,
    countryCode: "RU",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "Hosting Network",
    totalReports: 69,
    numDistinctUsers: 17,
  },
  {
    ipAddress: "179.43.175.42",
    abuseConfidenceScore: 35,
    countryCode: "CH",
    usageType: "Data Center/Web Hosting/Transit",
    isp: "Private Layer",
    totalReports: 31,
    numDistinctUsers: 11,
  },
  {
    ipAddress: "198.51.100.24",
    abuseConfidenceScore: 28,
    countryCode: "US",
    usageType: "Reserved",
    isp: "Documentation Network",
    totalReports: 14,
    numDistinctUsers: 5,
  },
  {
    ipAddress: "203.0.113.19",
    abuseConfidenceScore: 25,
    countryCode: "JP",
    usageType: "Reserved",
    isp: "Documentation Network",
    totalReports: 9,
    numDistinctUsers: 3,
  },
].map((item, index) => ({
  ...item,
  lastReportedAt: new Date(Date.now() - index * 7 * 60000).toISOString(),
}));

const hasStorage = () =>
  typeof window !== "undefined" && typeof window.localStorage !== "undefined";

const clamp = (value: number, min: number, max: number) =>
  Math.min(max, Math.max(min, value));

const round = (value: number) => Math.round(value);

const isFiniteNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value);

const countryCoordinates: Record<string, { latitude: number; longitude: number }> = {
  BR: { latitude: -14.235, longitude: -51.9253 },
  CA: { latitude: 56.1304, longitude: -106.3468 },
  CH: { latitude: 46.8182, longitude: 8.2275 },
  CN: { latitude: 35.8617, longitude: 104.1954 },
  DE: { latitude: 51.1657, longitude: 10.4515 },
  FR: { latitude: 46.2276, longitude: 2.2137 },
  GB: { latitude: 55.3781, longitude: -3.436 },
  IN: { latitude: 20.5937, longitude: 78.9629 },
  IT: { latitude: 41.8719, longitude: 12.5674 },
  JP: { latitude: 36.2048, longitude: 138.2529 },
  NL: { latitude: 52.1326, longitude: 5.2913 },
  RU: { latitude: 61.524, longitude: 105.3188 },
  SG: { latitude: 1.3521, longitude: 103.8198 },
  US: { latitude: 39.8283, longitude: -98.5795 },
};

const toDisplayTime = (timestamp: string) =>
  new Date(timestamp).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });

const toCountryName = (countryCode?: string) => {
  if (!countryCode) return "Unknown";

  try {
    const displayNames = new Intl.DisplayNames(["en"], { type: "region" });
    return displayNames.of(countryCode.toUpperCase()) || countryCode;
  } catch {
    return countryCode.toUpperCase();
  }
};

export const countryCodeToFlag = (countryCode?: string) => {
  const code = countryCode?.trim().toUpperCase();
  if (!code || code.length !== 2) return "";

  return Array.from(code)
    .map((letter) => String.fromCodePoint(127397 + letter.charCodeAt(0)))
    .join("");
};

export const getSeverity = (score: number): ThreatSeverity => {
  if (score <= 30) return "Low";
  if (score <= 60) return "Medium";
  if (score <= 80) return "High";
  return "Critical";
};

export const getSeverityBadgeVariant = (
  severity: ThreatSeverity
): BadgeVariant => {
  switch (severity) {
    case "Critical":
      return "destructive";
    case "High":
      return "warning";
    case "Medium":
      return "default";
    case "Low":
    default:
      return "outline";
  }
};

const getThreatType = (score: number, usageType?: string, domain?: string) => {
  const usage = usageType?.toLowerCase() || "";

  if (score >= 81) return "Critical Attack";
  if (score >= 61) return "Malware Source";
  if (usage.includes("hosting") || domain) return "Command and Control";
  if (score >= 31) return "Suspicious Activity";
  return "Reconnaissance";
};

export const getRecommendationsForSeverity = (
  severity: ThreatSeverity
): string[] => {
  switch (severity) {
    case "Critical":
      return [
        "Block IP immediately",
        "Enable or tighten firewall rules",
        "Review authentication and perimeter logs",
        "Escalate to incident response",
      ];
    case "High":
      return [
        "Monitor source activity",
        "Investigate related sessions",
        "Rate-limit suspicious traffic",
      ];
    case "Medium":
      return [
        "Continue monitoring source",
        "Correlate with endpoint and network logs",
        "Add source to watchlist",
      ];
    case "Low":
    default:
      return [
        "Track reputation changes",
        "Retain event for baseline analysis",
      ];
  }
};

const getTarget = (): ThreatTarget => {
  const countryCode =
    import.meta.env.VITE_PROTECTED_COUNTRY_CODE?.toString() || "US";

  return {
    name: import.meta.env.VITE_PROTECTED_ASSET_NAME?.toString() || "Protected Server",
    country:
      import.meta.env.VITE_PROTECTED_COUNTRY?.toString() ||
      toCountryName(countryCode),
    countryCode,
    region: import.meta.env.VITE_PROTECTED_REGION?.toString() || "Primary SOC",
    city: import.meta.env.VITE_PROTECTED_CITY?.toString() || "Protected Zone",
    latitude: Number(import.meta.env.VITE_PROTECTED_LATITUDE ?? 39.8283),
    longitude: Number(import.meta.env.VITE_PROTECTED_LONGITUDE ?? -98.5795),
    flag: countryCodeToFlag(countryCode),
  };
};

const loadGeoCache = (): Record<string, CachedLocation> => {
  if (!hasStorage()) return {};

  try {
    const raw = window.localStorage.getItem(GEO_CACHE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, CachedLocation>) : {};
  } catch {
    return {};
  }
};

const saveGeoCache = (cache: Record<string, CachedLocation>) => {
  if (!hasStorage()) return;

  try {
    window.localStorage.setItem(GEO_CACHE_KEY, JSON.stringify(cache));
  } catch {
    // Geolocation cache is an optimization only.
  }
};

const loadBlacklistCache = (): AbuseIpDbBlacklistItem[] | null => {
  if (!hasStorage()) return null;

  try {
    const raw = window.localStorage.getItem(BLACKLIST_CACHE_KEY);
    if (!raw) return null;

    const parsed = JSON.parse(raw) as {
      data?: AbuseIpDbBlacklistItem[];
      cachedAt?: number;
    };

    if (!Array.isArray(parsed.data) || parsed.data.length === 0) {
      return null;
    }

    return parsed.data;
  } catch {
    return null;
  }
};

const saveBlacklistCache = (data: AbuseIpDbBlacklistItem[]) => {
  if (!hasStorage() || data.length === 0) return;

  try {
    window.localStorage.setItem(
      BLACKLIST_CACHE_KEY,
      JSON.stringify({ data, cachedAt: Date.now() })
    );
  } catch {
    // Blacklist cache is only used to keep the dashboard populated during quota outages.
  }
};

const getGeolocationBaseUrl = () =>
  import.meta.env.VITE_IP_GEOLOCATION_BASE_URL?.toString() || "https://ipwho.is";

const getCountryLocation = (
  ipAddress: string,
  countryCode?: string,
  isp?: string
): ThreatLocation => {
  const code = countryCode?.toUpperCase() || "";
  const coordinates = countryCoordinates[code];

  return {
    ipAddress,
    country: toCountryName(code),
    countryCode: code,
    region: "Unknown",
    city: "Unknown",
    latitude: coordinates?.latitude ?? null,
    longitude: coordinates?.longitude ?? null,
    flag: countryCodeToFlag(code),
    isp: isp || "Unknown",
    organization: "Unknown",
  };
};

const geolocateIp = async (
  ipAddress: string,
  fallbackCountryCode?: string,
  fallbackIsp?: string
): Promise<ThreatLocation> => {
  const cache = loadGeoCache();
  const cached = cache[ipAddress];
  const fallbackCode = fallbackCountryCode?.toUpperCase() || "";
  const fallbackCountry = toCountryName(fallbackCode);

  if (cached && Date.now() - cached.cachedAt < GEO_CACHE_TTL_MS) {
    return cached.location;
  }

  if (import.meta.env.VITE_ENABLE_IP_GEOLOCATION !== "true") {
    return getCountryLocation(ipAddress, fallbackCountryCode, fallbackIsp);
  }

  const pending = pendingGeoRequests.get(ipAddress);
  if (pending) return pending;

  const request = fetch(`${getGeolocationBaseUrl()}/${encodeURIComponent(ipAddress)}`)
    .then(async (response) => {
      if (!response.ok) {
        throw new Error(`IP geolocation failed with ${response.status}`);
      }

      return (await response.json()) as IpWhoIsResponse;
    })
    .then((data) => {
      const countryCode = (data.country_code || fallbackCode || "").toUpperCase();
      const location: ThreatLocation = {
        ipAddress,
        country: data.country || fallbackCountry,
        countryCode,
        region: data.region || "Unknown",
        city: data.city || "Unknown",
        latitude: isFiniteNumber(data.latitude) ? data.latitude : null,
        longitude: isFiniteNumber(data.longitude) ? data.longitude : null,
        flag: countryCodeToFlag(countryCode),
        isp: data.connection?.isp || fallbackIsp || "Unknown",
        organization: data.connection?.org || "Unknown",
      };

      cache[ipAddress] = {
        location,
        cachedAt: Date.now(),
      };
      saveGeoCache(cache);

      return location;
    })
    .catch(() => ({
      ipAddress,
      country: fallbackCountry,
      countryCode: fallbackCode,
      region: "Unknown",
      city: "Unknown",
      latitude: null,
      longitude: null,
      flag: countryCodeToFlag(fallbackCode),
      isp: fallbackIsp || "Unknown",
      organization: "Unknown",
    }))
    .finally(() => {
      pendingGeoRequests.delete(ipAddress);
    });

  pendingGeoRequests.set(ipAddress, request);
  return request;
};

const getBlacklistEndpoint = () => {
  const baseUrl =
    import.meta.env.VITE_ABUSEIPDB_BASE_URL?.toString() ||
    (import.meta.env.DEV
      ? "/api/abuseipdb/api/v2"
      : "https://api.abuseipdb.com/api/v2");
  const proxy = import.meta.env.VITE_ABUSEIPDB_PROXY_URL?.toString();
  const configuredConfidence = Number(
    import.meta.env.VITE_ABUSEIPDB_CONFIDENCE_MINIMUM ?? 25
  );
  const confidenceMinimum = clamp(
    Number.isFinite(configuredConfidence) ? configuredConfidence : 25,
    25,
    100
  );
  const limit = Number(import.meta.env.VITE_THREAT_LIMIT ?? 20);
  const rawUrl = `${baseUrl}/blacklist?confidenceMinimum=${confidenceMinimum}&limit=${limit}`;

  if (rawUrl.startsWith("/")) {
    return rawUrl;
  }

  if (!proxy || import.meta.env.VITE_ABUSEIPDB_DISABLE_PROXY === "true") {
    return rawUrl;
  }

  return `${proxy}${rawUrl}`;
};

const fetchBlacklist = async () => {
  const apiKey = import.meta.env.VITE_ABUSEIPDB_KEY?.toString();
  if (!apiKey) {
    throw new Error("Missing VITE_ABUSEIPDB_KEY");
  }

  const response = await fetch(getBlacklistEndpoint(), {
    headers: {
      Key: apiKey,
      Accept: "application/json",
    },
  });

  if (!response.ok) {
    let detail = "";

    try {
      const result = (await response.json()) as AbuseIpDbResponse;
      detail = result.errors?.[0]?.detail || "";
    } catch {
      detail = "";
    }

    throw new Error(
      detail || `AbuseIPDB request failed with ${response.status}`
    );
  }

  const result = (await response.json()) as AbuseIpDbResponse;

  if (!Array.isArray(result.data)) {
    const detail = result.errors?.[0]?.detail || "No blacklist data returned";
    throw new Error(detail);
  }

  saveBlacklistCache(result.data);

  return result.data;
};

const toThreatIntel = async (
  item: AbuseIpDbBlacklistItem,
  index: number,
  now: string,
  target: ThreatTarget
): Promise<ThreatIntel> => {
  const score = clamp(Number(item.abuseConfidenceScore || 0), 0, 100);
  const severity = getSeverity(score);
  const location = await geolocateIp(
    item.ipAddress,
    item.countryCode,
    item.isp
  );
  const timestamp = item.lastReportedAt || now;
  const threatType = getThreatType(score, item.usageType, item.domain);

  return {
    id: `${item.ipAddress}-${timestamp}-${index}`,
    ipAddress: item.ipAddress,
    score,
    totalReports: Number(item.totalReports || 0),
    numDistinctUsers: Number(item.numDistinctUsers || 0),
    lastReportedAt: timestamp,
    timestamp,
    threatType,
    severity,
    location,
    target,
    status: score > 50 ? "fail" : "success",
    usageType: item.usageType || "Unknown",
    domain: item.domain || "",
    recommendations: getRecommendationsForSeverity(severity),
  };
};

const toEventType = (threatType: string) =>
  threatType.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");

const buildSecurityScore = (threats: ThreatIntel[]): SecurityScore => {
  const averageSeverity = threats.length
    ? round(
        threats.reduce((sum, threat) => sum + threat.score, 0) / threats.length
      )
    : 0;
  const criticalThreats = threats.filter(
    (threat) => threat.severity === "Critical"
  ).length;
  const volumePenalty = Math.min(25, threats.length * 1.2);
  const severityPenalty = averageSeverity * 0.45;
  const criticalPenalty = Math.min(30, criticalThreats * 6);
  const value = round(
    clamp(100 - volumePenalty - severityPenalty - criticalPenalty, 0, 100)
  );
  const status =
    value >= 80
      ? "Strong"
      : value >= 60
      ? "Guarded"
      : value >= 40
      ? "Elevated"
      : "At Risk";

  return {
    value,
    status,
    averageSeverity,
    criticalThreats,
    recommendation:
      criticalThreats > 0
        ? "Prioritize critical source blocking and log review."
        : "Maintain monitoring and review high-confidence sources.",
  };
};

const buildMetrics = (
  threats: ThreatIntel[],
  securityScore: SecurityScore
): SecurityMetric[] => {
  const blockedAttacks = threats.filter((threat) => threat.score > 50).length;
  const processed = threats.reduce(
    (sum, threat) => sum + threat.totalReports,
    0
  );

  return [
    {
      title: "Active Threats",
      value: threats.length,
      icon: "alert",
      color: "destructive",
      progress: clamp(threats.length * 5, 0, 100),
    },
    {
      title: "Blocked Attacks",
      value: blockedAttacks,
      icon: "shield",
      color: "success",
      progress: clamp(blockedAttacks * 5, 0, 100),
    },
    {
      title: "Events Processed",
      value: processed,
      icon: "activity",
      color: "primary",
      progress: clamp(processed / 10, 0, 100),
    },
    {
      title: "System Health",
      value: `${securityScore.value}%`,
      icon: "health",
      color: securityScore.value >= 60 ? "success" : "destructive",
      progress: securityScore.value,
    },
  ];
};

const sortThreatsNewestFirst = (threats: ThreatIntel[]) =>
  [...threats].sort(
    (a, b) =>
      new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime() ||
      b.score - a.score
  );

const buildAlerts = (threats: ThreatIntel[]): AlertItem[] =>
  sortThreatsNewestFirst(threats)
    .slice(0, 12)
    .map((threat) => ({
      id: threat.id,
      title: "Live Threat Detected",
      location: threat.location.country
        ? `${threat.location.flag} ${threat.location.city}, ${threat.location.country}`
        : threat.ipAddress,
      ipAddress: threat.ipAddress,
      score: threat.score,
      severity: threat.severity,
      threatType: threat.threatType,
      timestamp: threat.timestamp,
      city: threat.location.city,
      region: threat.location.region,
      country: threat.location.country,
      flag: threat.location.flag,
    }));

const buildLogs = (threats: ThreatIntel[]): LogEvent[] =>
  sortThreatsNewestFirst(threats).map((threat) => ({
    id: threat.id,
    timestamp: threat.timestamp,
    source_ip: threat.ipAddress,
    destination_ip: threat.target.name,
    event_type: toEventType(threat.threatType),
    status: threat.status,
    score: threat.score,
    severity: threat.severity,
    threat_type: threat.threatType,
    country: threat.location.country,
    region: threat.location.region,
    city: threat.location.city,
    flag: threat.location.flag,
  }));

const buildChartData = (threats: ThreatIntel[]): ThreatChartPoint[] =>
  [...threats]
    .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
    .slice(-10)
    .map((threat) => ({
      time: toDisplayTime(threat.timestamp),
      threats: threat.score,
      blocked: threat.totalReports,
    }));

const buildHeatmapData = (threats: ThreatIntel[]): HeatmapPoint[] =>
  threats.slice(0, 10).map((threat, index) => ({
    hour: `T${index + 1}`,
    count: threat.score,
    country: threat.location.country,
  }));

const emptyCountryAnalytics = (): CountryThreatAnalytics => ({
  topAttackedCountries: [],
  topMaliciousSourceCountries: [],
  threatCountByCountry: [],
  severityScoreByCountry: [],
});

const addCountryThreat = (
  map: Map<string, CountryThreatRow & { totalSeverity: number }>,
  country: string,
  countryCode: string,
  flag: string,
  score: number,
  severity: ThreatSeverity
) => {
  const key = countryCode || country || "Unknown";
  const existing =
    map.get(key) ||
    ({
      country: country || "Unknown",
      countryCode,
      flag,
      threatCount: 0,
      averageSeverityScore: 0,
      criticalCount: 0,
      maxSeverity: severity,
      totalSeverity: 0,
    } satisfies CountryThreatRow & { totalSeverity: number });

  existing.threatCount += 1;
  existing.totalSeverity += score;
  existing.averageSeverityScore = round(existing.totalSeverity / existing.threatCount);
  existing.criticalCount += severity === "Critical" ? 1 : 0;
  existing.maxSeverity =
    severityRank[severity] > severityRank[existing.maxSeverity]
      ? severity
      : existing.maxSeverity;

  map.set(key, existing);
};

const sortCountryRows = (
  rows: Array<CountryThreatRow & { totalSeverity: number }>
) =>
  rows
    .map(({ totalSeverity, ...row }) => row)
    .sort(
      (a, b) =>
        b.threatCount - a.threatCount ||
        b.averageSeverityScore - a.averageSeverityScore
    );

const buildCountryAnalytics = (
  threats: ThreatIntel[]
): CountryThreatAnalytics => {
  if (!threats.length) return emptyCountryAnalytics();

  const sourceCountries = new Map<
    string,
    CountryThreatRow & { totalSeverity: number }
  >();
  const targetCountries = new Map<
    string,
    CountryThreatRow & { totalSeverity: number }
  >();

  threats.forEach((threat) => {
    addCountryThreat(
      sourceCountries,
      threat.location.country,
      threat.location.countryCode,
      threat.location.flag,
      threat.score,
      threat.severity
    );
    addCountryThreat(
      targetCountries,
      threat.target.country,
      threat.target.countryCode,
      threat.target.flag,
      threat.score,
      threat.severity
    );
  });

  const sourceRows = sortCountryRows(Array.from(sourceCountries.values()));
  const targetRows = sortCountryRows(Array.from(targetCountries.values()));
  const severityRows = [...sourceRows].sort(
    (a, b) => b.averageSeverityScore - a.averageSeverityScore
  );

  return {
    topAttackedCountries: targetRows.slice(0, 5),
    topMaliciousSourceCountries: sourceRows.slice(0, 5),
    threatCountByCountry: sourceRows,
    severityScoreByCountry: severityRows.slice(0, 8),
  };
};

const buildTrendPrediction = (
  threats: ThreatIntel[]
): ThreatPredictionPoint[] => {
  const sorted = [...threats]
    .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
    .slice(-10);

  if (!sorted.length) return [];

  const points: ThreatPredictionPoint[] = sorted.map((threat, index) => ({
    time: `T${index + 1}`,
    actual: threat.score,
    predicted: null,
  }));

  const values = sorted.map((threat) => threat.score);
  let predicted = values[values.length - 1] || 0;

  if (values.length >= 2) {
    const n = values.length;
    const sumX = values.reduce((sum, _value, index) => sum + index, 0);
    const sumY = values.reduce((sum, value) => sum + value, 0);
    const sumXY = values.reduce((sum, value, index) => sum + index * value, 0);
    const sumX2 = values.reduce((sum, _value, index) => sum + index * index, 0);
    const denominator = n * sumX2 - sumX * sumX;
    const slope = denominator === 0 ? 0 : (n * sumXY - sumX * sumY) / denominator;
    const intercept = (sumY - slope * sumX) / n;
    predicted = intercept + slope * n;
  }

  const lastPoint = points[points.length - 1];
  lastPoint.predicted = lastPoint.actual;

  return [
    ...points,
    {
      time: `T${points.length + 1}`,
      actual: null,
      predicted: round(clamp(predicted, 0, 100)),
    },
  ];
};

const buildRecommendations = (threats: ThreatIntel[]): RecommendationSet[] => {
  if (!threats.length) {
    return [
      {
        severity: "Low",
        title: "No active critical source",
        sourceIp: "N/A",
        items: ["Continue baseline monitoring", "Review dashboard access logs"],
      },
    ];
  }

  return [...threats]
    .sort((a, b) => b.score - a.score)
    .slice(0, 3)
    .map((threat) => ({
      severity: threat.severity,
      title: `${threat.severity} response for ${threat.threatType}`,
      sourceIp: threat.ipAddress,
      items: threat.recommendations,
    }));
};

const buildAttackFlows = (threats: ThreatIntel[]): AttackFlow[] =>
  threats
    .filter(
      (threat) =>
        isFiniteNumber(threat.location.latitude) &&
        isFiniteNumber(threat.location.longitude)
    )
    .map((threat) => ({
      id: threat.id,
      source: threat.location,
      target: threat.target,
      severity: threat.severity,
      score: threat.score,
      threatType: threat.threatType,
      timestamp: threat.timestamp,
    }));

const buildSnapshot = (
  threats: ThreatIntel[],
  now: string,
  warning?: string
): ThreatSnapshot => {
  const securityScore = buildSecurityScore(threats);

  return {
    threats,
    metrics: buildMetrics(threats, securityScore),
    alerts: buildAlerts(threats),
    logs: buildLogs(threats),
    chartData: buildChartData(threats),
    heatmapData: buildHeatmapData(threats),
    countryAnalytics: buildCountryAnalytics(threats),
    trendPrediction: buildTrendPrediction(threats),
    securityScore,
    recommendations: buildRecommendations(threats),
    attackFlows: buildAttackFlows(threats),
    lastUpdated: now,
    fetchedAt: Date.now(),
    warning,
  };
};

const getErrorMessage = (error: unknown) =>
  error instanceof Error
    ? error.message
    : "Threat data refresh failed. Keeping previous dashboard data visible.";

export const getThreatSnapshot = async (
  forceRefresh = false
): Promise<ThreatSnapshot> => {
  if (
    !forceRefresh &&
    snapshotCache &&
    Date.now() - snapshotCache.fetchedAt < SNAPSHOT_TTL_MS
  ) {
    return snapshotCache;
  }

  if (pendingSnapshotPromise) return pendingSnapshotPromise;

  pendingSnapshotPromise = (async () => {
    const now = new Date().toISOString();

    try {
      const target = getTarget();
      const blacklist = await fetchBlacklist();
      const threats = await Promise.all(
        blacklist.map((item, index) => toThreatIntel(item, index, now, target))
      );

      snapshotCache = buildSnapshot(threats, now);
      return snapshotCache;
    } catch (error) {
      const warning = getErrorMessage(error);
      console.error("Threat service error:", error);

      if (snapshotCache) {
        snapshotCache = {
          ...snapshotCache,
          fetchedAt: Date.now(),
          warning,
        };
        return snapshotCache;
      }

      const target = getTarget();
      const fallbackData = loadBlacklistCache() || fallbackBlacklist;
      const threats = await Promise.all(
        fallbackData.map((item, index) => toThreatIntel(item, index, now, target))
      );

      snapshotCache = buildSnapshot(threats, now, warning);
      return snapshotCache;
    } finally {
      pendingSnapshotPromise = null;
    }
  })();

  return pendingSnapshotPromise;
};

export const getAuditEvents = (limit = 20): AuditEvent[] => {
  if (!hasStorage()) return [];

  try {
    const raw = window.localStorage.getItem(AUDIT_LOG_KEY);
    const events = raw ? (JSON.parse(raw) as AuditEvent[]) : [];
    return events.slice(0, limit);
  } catch {
    return [];
  }
};

export const recordAuditEvent = (
  action: AuditAction,
  details: string
): AuditEvent => {
  const event: AuditEvent = {
    id:
      typeof crypto !== "undefined" && "randomUUID" in crypto
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(16).slice(2)}`,
    action,
    actor: "dashboard",
    details,
    timestamp: new Date().toISOString(),
  };

  if (hasStorage()) {
    const events = getAuditEvents(100);
    window.localStorage.setItem(
      AUDIT_LOG_KEY,
      JSON.stringify([event, ...events].slice(0, 100))
    );
    window.dispatchEvent(new CustomEvent("siem:audit", { detail: event }));
  }

  return event;
};

export const threatService = {
  getThreatSnapshot,
  getSeverity,
  getSeverityBadgeVariant,
  getRecommendationsForSeverity,
  getAuditEvents,
  recordAuditEvent,
};

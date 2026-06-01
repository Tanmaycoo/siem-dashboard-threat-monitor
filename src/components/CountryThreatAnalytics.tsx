import { memo } from "react";
import { Card } from "@/components/ui/card";
import type {
  CountryThreatAnalytics as CountryThreatAnalyticsData,
  CountryThreatRow,
} from "@/services/threatService";
import { SeverityBadge } from "./SeverityBadge";

interface CountryThreatAnalyticsProps {
  analytics: CountryThreatAnalyticsData;
}

const CountryRows = ({ rows }: { rows: CountryThreatRow[] }) => (
  <div className="space-y-3">
    {rows.length === 0 && (
      <p className="text-sm text-muted-foreground">No country data available</p>
    )}
    {rows.map((row) => (
      <div
        key={`${row.countryCode}-${row.country}`}
        className="flex items-center justify-between gap-3 border-b border-border/50 pb-2 last:border-b-0"
      >
        <div className="min-w-0">
          <p className="text-sm font-medium text-foreground truncate">
            {row.flag} {row.country}
          </p>
          <p className="text-xs text-muted-foreground">
            {row.threatCount} threats · avg {row.averageSeverityScore}%
          </p>
        </div>
        <SeverityBadge severity={row.maxSeverity} />
      </div>
    ))}
  </div>
);

const CountryThreatAnalyticsComponent = ({
  analytics,
}: CountryThreatAnalyticsProps) => (
  <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
    <h3 className="text-lg font-semibold text-foreground mb-4">
      Country Threat Analytics
    </h3>

    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div>
        <h4 className="text-sm font-semibold text-foreground mb-3">
          Top Attacked Countries
        </h4>
        <CountryRows rows={analytics.topAttackedCountries} />
      </div>

      <div>
        <h4 className="text-sm font-semibold text-foreground mb-3">
          Top Malicious Source Countries
        </h4>
        <CountryRows rows={analytics.topMaliciousSourceCountries} />
      </div>

      <div>
        <h4 className="text-sm font-semibold text-foreground mb-3">
          Threat Count by Country
        </h4>
        <CountryRows rows={analytics.threatCountByCountry.slice(0, 5)} />
      </div>

      <div>
        <h4 className="text-sm font-semibold text-foreground mb-3">
          Country-wise Severity Score
        </h4>
        <CountryRows rows={analytics.severityScoreByCountry.slice(0, 5)} />
      </div>
    </div>
  </Card>
);

export const CountryThreatAnalytics = memo(CountryThreatAnalyticsComponent);

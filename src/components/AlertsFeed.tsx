import { memo } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { AlertTriangle } from "lucide-react";
import type { AlertItem } from "@/services/threatService";
import { SeverityBadge } from "./SeverityBadge";

interface AlertsFeedProps {
  expanded?: boolean;
  alerts: AlertItem[];
  acknowledgedIds?: Set<string>;
  onAcknowledge?: (alert: AlertItem) => void;
}

const AlertsFeedComponent = ({
  expanded = false,
  alerts,
  acknowledgedIds = new Set<string>(),
  onAcknowledge,
}: AlertsFeedProps) => {
  const visibleAlerts = expanded ? alerts : alerts.slice(0, 6);

  return (
    <ScrollArea className={expanded ? "h-[600px]" : "h-[400px]"}>
      <div className="space-y-3">
        {visibleAlerts.map((alert) => {
          const acknowledged = acknowledgedIds.has(alert.id);

          return (
            <div key={alert.id} className="p-4 border rounded-lg">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-red-500" />
                <span>{alert.title}</span>
              </div>
              <p className="text-sm text-muted-foreground mt-1">
                {alert.flag} {alert.ipAddress} · {alert.city}, {alert.region},{" "}
                {alert.country}
              </p>
              <div className="flex flex-wrap items-center gap-2 mt-3">
                <SeverityBadge severity={alert.severity} score={alert.score} />
                <Badge variant="outline">{alert.threatType}</Badge>
                <span className="text-xs text-muted-foreground">
                  {new Date(alert.timestamp).toLocaleString()}
                </span>
                {onAcknowledge && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="ml-auto"
                    disabled={acknowledged}
                    onClick={() => onAcknowledge(alert)}
                  >
                    {acknowledged ? "Acknowledged" : "Acknowledge"}
                  </Button>
                )}
              </div>
            </div>
          );
        })}

        {visibleAlerts.length === 0 && (
          <div className="p-4 border rounded-lg text-sm text-muted-foreground">
            No live alerts detected
          </div>
        )}
      </div>
    </ScrollArea>
  );
};

export const AlertsFeed = memo(AlertsFeedComponent);

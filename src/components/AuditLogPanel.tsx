import { memo } from "react";
import { Card } from "@/components/ui/card";
import type { AuditEvent } from "@/services/threatService";

interface AuditLogPanelProps {
  events: AuditEvent[];
}

const actionLabels: Record<AuditEvent["action"], string> = {
  dashboard_access: "Dashboard Access",
  report_generation: "Report Generation",
  export_logs: "Export Logs",
  export_alerts: "Export Alerts",
  export_threat_data: "Export Threat Data",
  threat_acknowledgment: "Threat Acknowledgment",
};

const AuditLogPanelComponent = ({ events }: AuditLogPanelProps) => (
  <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
    <h3 className="text-lg font-semibold text-foreground mb-4">Audit Log</h3>

    <div className="space-y-3">
      {events.length === 0 && (
        <p className="text-sm text-muted-foreground">No audit events recorded</p>
      )}
      {events.slice(0, 8).map((event) => (
        <div
          key={event.id}
          className="border-b border-border/50 pb-3 last:border-b-0"
        >
          <div className="flex items-center justify-between gap-3">
            <p className="text-sm font-medium text-foreground">
              {actionLabels[event.action]}
            </p>
            <p className="text-xs text-muted-foreground whitespace-nowrap">
              {new Date(event.timestamp).toLocaleTimeString()}
            </p>
          </div>
          <p className="text-xs text-muted-foreground mt-1">{event.details}</p>
        </div>
      ))}
    </div>
  </Card>
);

export const AuditLogPanel = memo(AuditLogPanelComponent);

import { memo, useMemo } from "react";
import { Card } from "@/components/ui/card";
import {
  Shield,
  AlertTriangle,
  Activity,
  CheckCircle,
} from "lucide-react";
import type { SecurityMetric } from "@/services/threatService";

interface SecurityMetricsProps {
  metrics: SecurityMetric[];
}

const iconMap = {
  alert: AlertTriangle,
  shield: Shield,
  activity: Activity,
  health: CheckCircle,
};

const fallbackMetrics: SecurityMetric[] = [
  {
    title: "Active Threats",
    value: 0,
    icon: "alert",
    color: "destructive",
    progress: 0,
  },
  {
    title: "Blocked Attacks",
    value: 0,
    icon: "shield",
    color: "success",
    progress: 0,
  },
  {
    title: "Events Processed",
    value: 0,
    icon: "activity",
    color: "primary",
    progress: 0,
  },
  {
    title: "System Health",
    value: "100%",
    icon: "health",
    color: "success",
    progress: 100,
  },
];

const getColorClasses = (color: SecurityMetric["color"]) => {
  switch (color) {
    case "destructive":
      return "text-red-500";
    case "success":
      return "text-green-500";
    case "primary":
      return "text-blue-500";
    default:
      return "text-gray-500";
  }
};

const SecurityMetricsComponent = ({ metrics }: SecurityMetricsProps) => {
  const metricData = useMemo(
    () => (metrics.length ? metrics : fallbackMetrics),
    [metrics]
  );

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
      {metricData.map((metric) => {
        const MetricIcon = iconMap[metric.icon];

        return (
          <Card key={metric.title} className="p-6">
            <div className="flex items-center gap-3">
              <MetricIcon
                className={`w-5 h-5 ${getColorClasses(metric.color)}`}
              />
              <div>
                <p className="text-sm text-muted-foreground">{metric.title}</p>
                <p className="text-2xl font-bold">{metric.value}</p>
              </div>
            </div>

            <div className="mt-4 w-full bg-muted/20 rounded-full h-1">
              <div
                className="h-1 rounded-full bg-blue-500"
                style={{
                  width: `${Math.min(100, Math.max(0, metric.progress))}%`,
                }}
              />
            </div>
          </Card>
        );
      })}
    </div>
  );
};

export const SecurityMetrics = memo(SecurityMetricsComponent);

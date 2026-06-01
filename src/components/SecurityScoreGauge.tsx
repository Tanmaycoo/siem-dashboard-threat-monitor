import { memo, useMemo } from "react";
import {
  PolarAngleAxis,
  RadialBar,
  RadialBarChart,
  ResponsiveContainer,
} from "recharts";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import type { SecurityScore } from "@/services/threatService";

interface SecurityScoreGaugeProps {
  score: SecurityScore;
}

const SecurityScoreGaugeComponent = ({ score }: SecurityScoreGaugeProps) => {
  const data = useMemo(
    () => [
      {
        name: "Security Score",
        value: score.value,
        fill: score.value >= 60 ? "#0ea5e9" : "#ef4444",
      },
    ],
    [score.value]
  );

  return (
    <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-lg font-semibold text-foreground">
          Security Score
        </h3>
        <Badge variant={score.value >= 60 ? "default" : "destructive"}>
          {score.status}
        </Badge>
      </div>

      <div className="relative h-56">
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart
            innerRadius="72%"
            outerRadius="100%"
            data={data}
            startAngle={90}
            endAngle={-270}
          >
            <PolarAngleAxis
              type="number"
              domain={[0, 100]}
              angleAxisId={0}
              tick={false}
            />
            <RadialBar dataKey="value" background cornerRadius={8} />
          </RadialBarChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-4xl font-bold text-foreground">
            {score.value}
          </span>
          <span className="text-sm text-muted-foreground">of 100</span>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 text-sm text-muted-foreground">
        <div>
          <p>Avg Severity</p>
          <p className="text-foreground font-semibold">
            {score.averageSeverity}%
          </p>
        </div>
        <div>
          <p>Critical Threats</p>
          <p className="text-foreground font-semibold">
            {score.criticalThreats}
          </p>
        </div>
      </div>
    </Card>
  );
};

export const SecurityScoreGauge = memo(SecurityScoreGaugeComponent);

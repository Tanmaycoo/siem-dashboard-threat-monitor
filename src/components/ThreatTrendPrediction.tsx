import { memo } from "react";
import {
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card } from "@/components/ui/card";
import type { ThreatPredictionPoint } from "@/services/threatService";

interface ThreatTrendPredictionProps {
  data: ThreatPredictionPoint[];
}

const ThreatTrendPredictionComponent = ({
  data,
}: ThreatTrendPredictionProps) => (
  <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
    <h3 className="text-lg font-semibold text-foreground mb-4">
      Threat Trend Prediction
    </h3>

    <div className="h-80">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data}>
          <XAxis dataKey="time" />
          <YAxis domain={[0, 100]} />
          <Tooltip />
          <Line
            type="monotone"
            dataKey="actual"
            name="Actual Threat Level"
            stroke="#ef4444"
            strokeWidth={2}
            dot={{ r: 3 }}
            connectNulls
          />
          <Line
            type="monotone"
            dataKey="predicted"
            name="Predicted Threat Level"
            stroke="#0ea5e9"
            strokeWidth={2}
            strokeDasharray="5 5"
            dot={{ r: 3 }}
            connectNulls
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  </Card>
);

export const ThreatTrendPrediction = memo(ThreatTrendPredictionComponent);

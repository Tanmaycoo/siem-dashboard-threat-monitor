import { memo } from "react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import type { ThreatChartPoint } from "@/services/threatService";

interface ThreatChartProps {
  data: ThreatChartPoint[];
}

const ThreatChartComponent = ({ data }: ThreatChartProps) => (
  <div className="h-80">
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data}>
        <XAxis dataKey="time" />
        <YAxis />
        <Tooltip />
        <Area dataKey="threats" stroke="#ef4444" fill="#ef4444" />
      </AreaChart>
    </ResponsiveContainer>
  </div>
);

export const ThreatChart = memo(ThreatChartComponent);

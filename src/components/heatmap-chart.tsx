"use client";

import { memo } from "react";
import {
  ResponsiveContainer,
  BarChart,
  XAxis,
  YAxis,
  Tooltip,
  Bar,
} from "recharts";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import type { HeatmapPoint } from "@/services/threatService";

interface HeatmapChartProps {
  data: HeatmapPoint[];
}

const HeatmapChartComponent = ({ data }: HeatmapChartProps) => (
  <Card>
    <CardHeader>
      <CardTitle>Heatmap: Live Threat Feed</CardTitle>
    </CardHeader>

    <CardContent className="h-[300px]">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <XAxis dataKey="hour" />
          <YAxis />
          <Tooltip />
          <Bar dataKey="count" fill="#ef4444" />
        </BarChart>
      </ResponsiveContainer>
    </CardContent>
  </Card>
);

export const HeatmapChart = memo(HeatmapChartComponent);

import { memo } from "react";
import { Badge } from "@/components/ui/badge";
import {
  getSeverityBadgeVariant,
  type ThreatSeverity,
} from "@/services/threatService";

interface SeverityBadgeProps {
  severity: ThreatSeverity;
  score?: number;
}

const SeverityBadgeComponent = ({ severity, score }: SeverityBadgeProps) => (
  <Badge variant={getSeverityBadgeVariant(severity)}>
    {score === undefined ? severity : `${severity} ${score}%`}
  </Badge>
);

export const SeverityBadge = memo(SeverityBadgeComponent);

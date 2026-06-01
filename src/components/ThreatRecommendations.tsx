import { memo } from "react";
import { Card } from "@/components/ui/card";
import type { RecommendationSet } from "@/services/threatService";
import { SeverityBadge } from "./SeverityBadge";

interface ThreatRecommendationsProps {
  recommendations: RecommendationSet[];
}

const ThreatRecommendationsComponent = ({
  recommendations,
}: ThreatRecommendationsProps) => (
  <Card className="p-6 bg-card/50 backdrop-blur-sm shadow-card border border-border/50">
    <h3 className="text-lg font-semibold text-foreground mb-4">
      Threat Recommendations
    </h3>

    <div className="space-y-4">
      {recommendations.map((recommendation) => (
        <div
          key={`${recommendation.sourceIp}-${recommendation.title}`}
          className="border-b border-border/50 pb-4 last:border-b-0 last:pb-0"
        >
          <div className="flex flex-wrap items-center gap-2 mb-2">
            <SeverityBadge severity={recommendation.severity} />
            <span className="text-sm font-medium text-foreground">
              {recommendation.title}
            </span>
            <span className="text-xs text-muted-foreground">
              {recommendation.sourceIp}
            </span>
          </div>
          <ul className="list-disc pl-5 space-y-1 text-sm text-muted-foreground">
            {recommendation.items.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  </Card>
);

export const ThreatRecommendations = memo(ThreatRecommendationsComponent);

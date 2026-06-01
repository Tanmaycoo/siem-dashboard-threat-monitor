import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import mapboxgl from "mapbox-gl";
import "mapbox-gl/dist/mapbox-gl.css";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { MapPin, Zap, Shield } from "lucide-react";
import type { AttackFlow, ThreatIntel } from "@/services/threatService";
import { SeverityBadge } from "./SeverityBadge";

interface GeoMapProps {
  className?: string;
  threats: ThreatIntel[];
  attackFlows: AttackFlow[];
}

const FLOW_SOURCE_ID = "siem-attack-flows";
const FLOW_GLOW_LAYER_ID = "siem-attack-flows-glow";
const FLOW_LAYER_ID = "siem-attack-flows-line";

const dashArraySequence = [
  [0, 4, 3],
  [0.5, 4, 2.5],
  [1, 4, 2],
  [1.5, 4, 1.5],
  [2, 4, 1],
  [2.5, 4, 0.5],
  [3, 4, 0],
  [0, 0.5, 3, 3.5],
  [0, 1, 3, 3],
  [0, 1.5, 3, 2.5],
  [0, 2, 3, 2],
  [0, 2.5, 3, 1.5],
  [0, 3, 3, 1],
  [0, 3.5, 3, 0.5],
];

const severityColor = (severity: ThreatIntel["severity"]) => {
  switch (severity) {
    case "Critical":
      return "rgb(239,68,68)";
    case "High":
      return "rgb(251,191,36)";
    case "Medium":
      return "rgb(14,165,233)";
    case "Low":
    default:
      return "rgb(34,197,94)";
  }
};

const hasCoordinates = (threat: ThreatIntel) =>
  typeof threat.location.latitude === "number" &&
  typeof threat.location.longitude === "number";

const createFlowCollection = (flows: AttackFlow[]) =>
  ({
    type: "FeatureCollection",
    features: flows
      .filter(
        (flow) =>
          typeof flow.source.latitude === "number" &&
          typeof flow.source.longitude === "number"
      )
      .map((flow) => ({
        type: "Feature",
        properties: {
          id: flow.id,
          score: flow.score,
          severity: flow.severity,
          threatType: flow.threatType,
        },
        geometry: {
          type: "LineString",
          coordinates: [
            [flow.source.longitude, flow.source.latitude],
            [flow.target.longitude, flow.target.latitude],
          ],
        },
      })),
  } as GeoJSON.FeatureCollection<GeoJSON.LineString>);

const GeoMap: React.FC<GeoMapProps> = ({
  className = "",
  threats,
  attackFlows,
}) => {
  const mapContainer = useRef<HTMLDivElement>(null);
  const map = useRef<mapboxgl.Map | null>(null);
  const markers = useRef<mapboxgl.Marker[]>([]);
  const targetMarker = useRef<mapboxgl.Marker | null>(null);
  const animationFrame = useRef<number | null>(null);
  const dashIndex = useRef(0);
  const lastAnimationStep = useRef(0);

  const envToken = import.meta.env.VITE_MAPBOX_TOKEN?.toString() || "";
  const [mapboxToken, setMapboxToken] = useState(envToken);
  const [showTokenInput, setShowTokenInput] = useState(!envToken);
  const [selectedThreat, setSelectedThreat] = useState<ThreatIntel | null>(null);

  const mappedThreats = useMemo(
    () => threats.filter(hasCoordinates),
    [threats]
  );
  const target = attackFlows[0]?.target || threats[0]?.target;
  const mappedThreatsRef = useRef<ThreatIntel[]>(mappedThreats);
  const attackFlowsRef = useRef<AttackFlow[]>(attackFlows);
  const targetRef = useRef<ThreatIntel["target"] | undefined>(target);

  const clearMarkers = useCallback(() => {
    markers.current.forEach((marker) => marker.remove());
    markers.current = [];
  }, []);

  const addThreatMarkers = useCallback(() => {
    if (!map.current) return;

    clearMarkers();

    mappedThreatsRef.current.forEach((threat) => {
      const el = document.createElement("div");
      const intensity = threat.score / 100;
      el.style.width = `${20 + intensity * 30}px`;
      el.style.height = `${20 + intensity * 30}px`;
      el.style.borderRadius = "50%";
      el.style.cursor = "pointer";

      const color = severityColor(threat.severity);
      el.style.backgroundColor = color;
      el.style.opacity = "0.8";
      el.style.boxShadow = `0 0 20px ${color}`;
      el.style.animation = "pulse 2s infinite";

      el.addEventListener("click", () => {
        setSelectedThreat(threat);
      });

      const marker = new mapboxgl.Marker(el)
        .setLngLat([threat.location.longitude!, threat.location.latitude!])
        .addTo(map.current!);

      markers.current.push(marker);
    });
  }, [clearMarkers]);

  const addTargetMarker = useCallback(() => {
    const currentTarget = targetRef.current;
    if (!map.current || !currentTarget) return;

    targetMarker.current?.remove();

    const el = document.createElement("div");
    el.style.width = "18px";
    el.style.height = "18px";
    el.style.borderRadius = "50%";
    el.style.backgroundColor = "rgb(14,165,233)";
    el.style.border = "2px solid white";
    el.style.boxShadow = "0 0 18px rgb(14,165,233)";

    targetMarker.current = new mapboxgl.Marker(el)
      .setLngLat([currentTarget.longitude, currentTarget.latitude])
      .addTo(map.current);
  }, []);

  const updateAttackFlows = useCallback(() => {
    if (!map.current || !map.current.isStyleLoaded()) return;

    const collection = createFlowCollection(attackFlowsRef.current);
    const existingSource = map.current.getSource(
      FLOW_SOURCE_ID
    ) as mapboxgl.GeoJSONSource | undefined;

    if (existingSource) {
      existingSource.setData(collection);
      return;
    }

    map.current.addSource(FLOW_SOURCE_ID, {
      type: "geojson",
      data: collection,
    });

    map.current.addLayer({
      id: FLOW_GLOW_LAYER_ID,
      type: "line",
      source: FLOW_SOURCE_ID,
      layout: {
        "line-cap": "round",
        "line-join": "round",
      },
      paint: {
        "line-color": "#ef4444",
        "line-width": 5,
        "line-opacity": 0.22,
      },
    });

    map.current.addLayer({
      id: FLOW_LAYER_ID,
      type: "line",
      source: FLOW_SOURCE_ID,
      layout: {
        "line-cap": "round",
        "line-join": "round",
      },
      paint: {
        "line-color": [
          "match",
          ["get", "severity"],
          "Critical",
          "#ef4444",
          "High",
          "#f59e0b",
          "Medium",
          "#0ea5e9",
          "#22c55e",
        ],
        "line-width": [
          "interpolate",
          ["linear"],
          ["get", "score"],
          0,
          1,
          100,
          3,
        ],
        "line-opacity": 0.9,
        "line-dasharray": dashArraySequence[0],
      },
    });
  }, []);

  const animateAttackFlows = useCallback((timestamp = 0) => {
    if (!map.current) return;

    if (timestamp - lastAnimationStep.current > 120) {
      lastAnimationStep.current = timestamp;
      dashIndex.current = (dashIndex.current + 1) % dashArraySequence.length;

      if (map.current.getLayer(FLOW_LAYER_ID)) {
        map.current.setPaintProperty(
          FLOW_LAYER_ID,
          "line-dasharray",
          dashArraySequence[dashIndex.current]
        );
      }
    }

    animationFrame.current = requestAnimationFrame(animateAttackFlows);
  }, []);

  const initializeMap = useCallback((token: string) => {
    if (!mapContainer.current || map.current) return;

    mapboxgl.accessToken = token;

    map.current = new mapboxgl.Map({
      container: mapContainer.current,
      style: "mapbox://styles/mapbox/dark-v11",
      projection: "globe" as mapboxgl.ProjectionSpecification,
      zoom: 1.5,
      center: [30, 15],
    });

    map.current.addControl(new mapboxgl.NavigationControl(), "top-right");

    map.current.on("style.load", () => {
      map.current?.setFog({
        color: "rgb(30,30,40)",
        "high-color": "rgb(50,50,70)",
        "horizon-blend": 0.3,
      });

      addThreatMarkers();
      addTargetMarker();
      updateAttackFlows();

      if (animationFrame.current === null) {
        animationFrame.current = requestAnimationFrame(animateAttackFlows);
      }
    });
  }, [addTargetMarker, addThreatMarkers, animateAttackFlows, updateAttackFlows]);

  const handleTokenSubmit = () => {
    if (mapboxToken.trim()) {
      setShowTokenInput(false);
      initializeMap(mapboxToken);
    }
  };

  useEffect(() => {
    if (envToken && !map.current) {
      initializeMap(envToken);
    }

    return () => {
      if (animationFrame.current !== null) {
        cancelAnimationFrame(animationFrame.current);
      }
      clearMarkers();
      targetMarker.current?.remove();
      map.current?.remove();
      map.current = null;
    };
  }, [clearMarkers, envToken, initializeMap]);

  useEffect(() => {
    mappedThreatsRef.current = mappedThreats;
    attackFlowsRef.current = attackFlows;
    targetRef.current = target;

    if (!map.current) return;
    addThreatMarkers();
    addTargetMarker();
    updateAttackFlows();
  }, [
    addTargetMarker,
    addThreatMarkers,
    attackFlows,
    mappedThreats,
    target,
    updateAttackFlows,
  ]);

  if (showTokenInput) {
    return (
      <div className={`flex items-center justify-center h-96 ${className}`}>
        <Card className="p-6 max-w-md w-full">
          <div className="text-center space-y-4">
            <MapPin className="w-12 h-12 mx-auto" />
            <h3 className="text-lg font-semibold">Configure Mapbox</h3>
            <Input
              type="text"
              placeholder="Enter Mapbox Token"
              value={mapboxToken}
              onChange={(event) => setMapboxToken(event.target.value)}
            />
            <Button onClick={handleTokenSubmit}>Initialize Map</Button>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className={`relative w-full h-96 ${className}`}>
      <div
        ref={mapContainer}
        className="absolute inset-0 rounded-lg overflow-hidden"
      />

      {selectedThreat && (
        <div className="absolute bottom-4 right-4 bg-card p-4 rounded-lg">
          <h4>
            {selectedThreat.location.flag} {selectedThreat.location.city},{" "}
            {selectedThreat.location.country}
          </h4>
          <p className="text-xs text-muted-foreground">
            {selectedThreat.ipAddress}
          </p>
          <div className="flex items-center gap-2 mt-2">
            <Zap className="w-4 h-4" />
            <span>{selectedThreat.threatType}</span>
          </div>
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4" />
            <span>{selectedThreat.score}%</span>
          </div>
          <div className="flex items-center gap-2 mt-2">
            <SeverityBadge
              severity={selectedThreat.severity}
              score={selectedThreat.score}
            />
            <Badge variant="outline">{selectedThreat.location.region}</Badge>
          </div>
        </div>
      )}

      <style>
        {`
          @keyframes pulse {
            0%,100% { transform: scale(1); }
            50% { transform: scale(1.2); }
          }
        `}
      </style>
    </div>
  );
};

export { GeoMap };

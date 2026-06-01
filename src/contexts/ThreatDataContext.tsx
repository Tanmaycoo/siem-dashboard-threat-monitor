import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  getThreatSnapshot,
  type ThreatSnapshot,
} from "@/services/threatService";

interface ThreatDataContextValue {
  snapshot: ThreatSnapshot | null;
  isLoading: boolean;
  isRefreshing: boolean;
  warning: string | null;
  lastUpdated: string;
  refreshThreatData: () => Promise<void>;
}

const ThreatDataContext = createContext<ThreatDataContextValue | undefined>(
  undefined
);

const REFRESH_INTERVAL_MS = 5000;

export const ThreatDataProvider = ({ children }: { children: ReactNode }) => {
  const [snapshot, setSnapshot] = useState<ThreatSnapshot | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [warning, setWarning] = useState<string | null>(null);
  const inFlightRef = useRef(false);

  const refreshThreatData = useCallback(async () => {
    if (inFlightRef.current) return;

    inFlightRef.current = true;
    setIsRefreshing(true);

    try {
      const nextSnapshot = await getThreatSnapshot(true);
      setSnapshot((previousSnapshot) => nextSnapshot || previousSnapshot);
      setWarning(nextSnapshot.warning || null);
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : "Threat data refresh failed. Keeping previous dashboard data visible.";
      setWarning(message);
    } finally {
      inFlightRef.current = false;
      setIsLoading(false);
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    refreshThreatData();
    const interval = window.setInterval(refreshThreatData, REFRESH_INTERVAL_MS);

    return () => window.clearInterval(interval);
  }, [refreshThreatData]);

  const value = useMemo<ThreatDataContextValue>(
    () => ({
      snapshot,
      isLoading,
      isRefreshing,
      warning,
      lastUpdated: snapshot?.lastUpdated || "",
      refreshThreatData,
    }),
    [isLoading, isRefreshing, refreshThreatData, snapshot, warning]
  );

  return (
    <ThreatDataContext.Provider value={value}>
      {children}
    </ThreatDataContext.Provider>
  );
};

// eslint-disable-next-line react-refresh/only-export-components
export const useThreatData = () => {
  const context = useContext(ThreatDataContext);

  if (!context) {
    throw new Error("useThreatData must be used within ThreatDataProvider");
  }

  return context;
};

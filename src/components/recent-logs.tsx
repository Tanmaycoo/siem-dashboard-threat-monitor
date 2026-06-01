import React, { memo, useEffect, useMemo, useState } from "react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { LogEvent } from "@/services/threatService";
import { SeverityBadge } from "./SeverityBadge";

type SortKey = keyof Pick<
  LogEvent,
  "timestamp" | "source_ip" | "destination_ip" | "event_type" | "status"
>;

interface LogsTableProps {
  initialSize?: number;
  logs: LogEvent[];
}

const LogsTableComponent = ({ initialSize = 20, logs }: LogsTableProps) => {
  const [query, setQuery] = useState("");
  const [sortBy, setSortBy] = useState<{ key: SortKey; dir: "asc" | "desc" }>({
    key: "timestamp",
    dir: "desc",
  });
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(initialSize);

  useEffect(() => {
    setPage(1);
  }, [logs.length]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    let result = logs;

    if (q) {
      result = logs.filter((row) =>
        [
          row.timestamp,
          row.source_ip,
          row.destination_ip,
          row.event_type,
          row.status,
          row.severity,
          row.threat_type,
          row.city,
          row.region,
          row.country,
        ]
          .join(" ")
          .toLowerCase()
          .includes(q)
      );
    }

    return [...result].sort((a, b) => {
      const { key, dir } = sortBy;
      let left: string | number = a[key];
      let right: string | number = b[key];

      if (key === "timestamp") {
        left = new Date(left).getTime();
        right = new Date(right).getTime();
      }

      if (left < right) return dir === "asc" ? -1 : 1;
      if (left > right) return dir === "asc" ? 1 : -1;
      return 0;
    });
  }, [logs, query, sortBy]);

  const total = filtered.length;
  const pages = Math.max(1, Math.ceil(total / perPage));
  const start = (page - 1) * perPage;
  const pageRows = filtered.slice(start, start + perPage);

  function toggleSort(key: SortKey) {
    setSortBy((sort) => {
      if (sort.key === key) {
        return { key, dir: sort.dir === "asc" ? "desc" : "asc" };
      }
      return { key, dir: "asc" };
    });
  }

  return (
    <Card className="p-4 sm:w-[1100px]">
      <CardHeader>
        <CardTitle>Logs Table</CardTitle>
      </CardHeader>

      <CardContent className="sm:w-[1100px]">
        <div className="flex gap-2 mb-4 flex-wrap items-center">
          <Input
            placeholder="Search timestamp, ip, type, status..."
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setPage(1);
            }}
            className="w-64"
          />

          <Select
            value={perPage.toString()}
            onValueChange={(value) => {
              setPerPage(Number(value));
              setPage(1);
            }}
          >
            <SelectTrigger className="w-[120px]">
              <SelectValue />
            </SelectTrigger>

            <SelectContent>
              <SelectItem value="10">10 / page</SelectItem>
              <SelectItem value="20">20 / page</SelectItem>
              <SelectItem value="50">50 / page</SelectItem>
            </SelectContent>
          </Select>

          <div className="ml-auto text-sm text-muted-foreground">
            Showing <strong>{total ? start + 1 : 0}</strong> -{" "}
            <strong>{Math.min(start + perPage, total)}</strong> of{" "}
            <strong>{total}</strong>
          </div>
        </div>

        <div className="overflow-auto border rounded">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead
                  onClick={() => toggleSort("timestamp")}
                  className="cursor-pointer"
                >
                  Timestamp
                </TableHead>
                <TableHead
                  onClick={() => toggleSort("source_ip")}
                  className="cursor-pointer"
                >
                  Source IP
                </TableHead>
                <TableHead
                  onClick={() => toggleSort("destination_ip")}
                  className="cursor-pointer"
                >
                  Destination IP
                </TableHead>
                <TableHead
                  onClick={() => toggleSort("event_type")}
                  className="cursor-pointer"
                >
                  Event Type
                </TableHead>
                <TableHead
                  onClick={() => toggleSort("status")}
                  className="cursor-pointer"
                >
                  Status
                </TableHead>
              </TableRow>
            </TableHeader>

            <TableBody>
              {pageRows.map((row) => (
                <TableRow key={row.id}>
                  <TableCell>
                    {new Date(row.timestamp).toLocaleString()}
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-col">
                      <span>
                        {row.flag} {row.source_ip}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {row.city}, {row.country}
                      </span>
                    </div>
                  </TableCell>
                  <TableCell>{row.destination_ip}</TableCell>
                  <TableCell>
                    <div className="flex flex-col gap-2">
                      <span>{row.event_type}</span>
                      <SeverityBadge severity={row.severity} score={row.score} />
                    </div>
                  </TableCell>
                  <TableCell>
                    <span
                      className={`px-2 py-1 rounded text-xs font-medium ${
                        row.status === "success"
                          ? "bg-green-100 text-green-800"
                          : "bg-red-100 text-red-800"
                      }`}
                    >
                      {row.status}
                    </span>
                  </TableCell>
                </TableRow>
              ))}

              {pageRows.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="text-center py-6">
                    No records
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>

        <div className="flex items-center gap-2 mt-3">
          <Button
            variant="outline"
            size="sm"
            disabled={page === 1}
            onClick={() => setPage((currentPage) => Math.max(1, currentPage - 1))}
          >
            Prev
          </Button>

          <div className="text-sm">
            Page <strong>{page}</strong> of <strong>{pages}</strong>
          </div>

          <Button
            variant="outline"
            size="sm"
            disabled={page >= pages}
            onClick={() => setPage((currentPage) => Math.min(pages, currentPage + 1))}
          >
            Next
          </Button>
        </div>
      </CardContent>
    </Card>
  );
};

const LogsTable = memo(LogsTableComponent);

export default LogsTable;

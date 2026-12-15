// A dashboard's charts: bar, line and donut widgets, loaded only when a dashboard
// has one. It registers on echarts/core just what these draw, and draws through Kumo's
// Chart, or its TimeseriesChart for a line on a time axis. At most six series or slices
// are coloured, by a key that doesn't depend on the order of the rows (platforms in the
// pickers' order, severities in Keelson's severity colours, anything else by its
// total); the rest fold into one grey "Other". Every chart describes itself for screen
// readers, and tooltips use ECharts' plain formatter, never HTML.

import { memo, useMemo } from "react";
import * as echarts from "echarts/core";
import { BarChart, LineChart, PieChart } from "echarts/charts";
import { AriaComponent, GridComponent, LegendComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { Chart, ChartPalette, TimeseriesChart } from "@cloudflare/kumo";
import type { QueryResult } from "../../../src/shared/data/api.ts";
import type { WidgetOptions, WidgetShape } from "../../../src/shared/data/dashboard.ts";
import type { LogicalType } from "../../../src/shared/data/types.ts";
import { useMode } from "../lib.ts";
import { chartData, donutData, formatValue, type ChartPalettes } from "../lib/query.ts";
import { severityColors } from "./charts.tsx";

echarts.use([BarChart, LineChart, PieChart, GridComponent, TooltipComponent, LegendComponent, AriaComponent, CanvasRenderer]);

const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
const stamp = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const listText = (names: string[]) => (names.length <= 1 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`);

function usePalette(dark: boolean): ChartPalettes {
  return useMemo(
    () => ({ categorical: (i: number) => ChartPalette.categorical(i, dark), other: ChartPalette.text("secondary", dark), severity: severityColors(dark) }),
    [dark],
  );
}

/** The line's state before it has two points: a line needs two to be one. */
function OnePoint({ height }: { height: number }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 text-center" style={{ height }}>
      <div className="text-sm text-kumo-default">The line appears after the second point</div>
      <div className="text-xs text-kumo-subtle">There is one point so far.</div>
    </div>
  );
}

/** Memoized: a dashboard draws again as each widget's result arrives, and a chart given the same props stays as it is. */
export const WidgetChart = memo(function WidgetChart({
  title,
  result,
  shape,
  types,
  options,
  height,
}: {
  title: string;
  result: QueryResult;
  shape: Extract<WidgetShape, { kind: "bar" | "line" | "donut" }>;
  types: readonly (LogicalType | "unknown")[];
  options?: WidgetOptions;
  height: number;
}) {
  const [mode] = useMode();
  const dark = mode === "dark";
  const palette = usePalette(dark);
  const format = (v: number) => formatValue(v, options?.format);
  const what = title || "This chart";

  const donut = useMemo(() => (shape.kind === "donut" ? donutData(result.rows, shape, palette) : null), [shape, result.rows, palette]);
  const data = useMemo(() => (shape.kind === "donut" ? null : chartData(result.rows, shape, types, palette)), [shape, result.rows, types, palette]);

  if (donut) {
    const total = donut.reduce((t, s) => t + s.value, 0);
    return (
      <Chart
        echarts={echarts}
        isDarkMode={dark}
        height={height}
        options={{
          aria: { enabled: true, label: { description: `${what}: a donut of ${listText(donut.map((s) => s.name))}, ${format(total)} in all.` } },
          tooltip: { trigger: "item", valueFormatter: (v) => format(Number(v)) },
          legend: { show: donut.length > 1, type: "scroll", bottom: 0, icon: "circle", itemWidth: 8, itemHeight: 8 },
          series: [
            {
              type: "pie",
              radius: ["48%", "72%"],
              center: ["50%", donut.length > 1 ? "45%" : "50%"],
              avoidLabelOverlap: true,
              label: { show: false },
              // A gap between slices, so neighbours stay apart without colour alone, on either theme's surface.
              padAngle: donut.length > 1 ? 1.5 : 0,
              itemStyle: { borderRadius: 2 },
              data: donut.map((s) => ({ name: s.name, value: s.value, itemStyle: { color: s.color } })),
            },
          ],
        }}
      />
    );
  }
  if (!data) return null;
  const names = data.series.map((s) => s.name);
  const description = `${what}: ${shape.kind === "line" ? "lines" : "bars"} of ${listText(names)} by ${result.columns[shape.kind === "donut" ? 0 : shape.x]?.name ?? "row"}.`;

  if (shape.kind === "line" && data.time) {
    if (data.xs.length < 2) return <OnePoint height={height} />;
    return (
      <TimeseriesChart
        echarts={echarts}
        isDarkMode={dark}
        height={height}
        type="line"
        data={data.series.map((s) => ({
          name: s.name,
          color: s.color,
          data: data.xs.flatMap((x, i) => (s.values[i] == null ? [] : [[x as number, s.values[i] as number] as [number, number]])),
        }))}
        xAxisTickFormat={day}
        tooltipTimestampFormat={stamp}
        tooltipValueFormat={format}
        ariaDescription={description}
      />
    );
  }

  const horizontal = shape.kind === "bar" && !!options?.horizontal;
  const stacked = shape.kind === "bar" && !!options?.stacked;
  const labels = data.xs.map((x) => (data.time ? day(x as number) : String(x)));
  const category = { type: "category" as const, data: labels, axisTick: { show: false } };
  const value = { type: "value" as const, axisLabel: { formatter: (v: number) => format(v) }, splitLine: { lineStyle: { opacity: 0.5 } } };
  const radius = horizontal ? [0, 4, 4, 0] : [4, 4, 0, 0];
  return (
    <Chart
      echarts={echarts}
      isDarkMode={dark}
      height={height}
      options={{
        aria: { enabled: true, label: { description } },
        grid: { left: 8, right: 16, top: data.series.length > 1 ? 32 : 12, bottom: 8, containLabel: true },
        legend: { show: data.series.length > 1, type: "scroll", top: 0, icon: "roundRect", itemWidth: 12, itemHeight: 4 },
        tooltip: { trigger: "axis", valueFormatter: (v) => (v == null ? "None" : format(Number(v))) },
        xAxis: horizontal ? value : category,
        yAxis: horizontal ? { ...category, inverse: true } : value,
        series:
          shape.kind === "line"
            ? data.series.map((s) => ({
                type: "line" as const,
                name: s.name,
                data: s.values,
                itemStyle: { color: s.color },
                lineStyle: { width: 2, color: s.color },
                showSymbol: data.xs.length <= 40,
                symbolSize: 8,
                connectNulls: false,
              }))
            : data.series.map((s, i) => ({
                type: "bar" as const,
                name: s.name,
                data: s.values,
                ...(stacked ? { stack: "total" } : {}),
                // Rounded ends where a bar ends: every bar, or the last part of a stack.
                itemStyle: { color: s.color, borderRadius: !stacked || i === data.series.length - 1 ? radius : 0 },
                barMaxWidth: 28,
              })),
      }}
    />
  );
});

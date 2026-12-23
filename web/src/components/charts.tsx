// Kumo TimeseriesChart wired to a tree-shaken ECharts build, and what every chart in
// the app shares: Kumo's chart in the app's own typeface, and the key that names its series.

import * as echarts from "echarts/core";
import { LineChart, BarChart } from "echarts/charts";
import { GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, AriaComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { ChartPalette, TimeseriesChart, cn } from "@cloudflare/kumo";
import { useMode, SCORED_SEVERITIES, SEVERITY_LABEL } from "../lib.ts";
import type { TrendPoint } from "../lib.ts";
type Point = TrendPoint;

echarts.use([LineChart, BarChart, GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, AriaComponent, CanvasRenderer]);

/**
 * ECharts as Kumo's charts are given it. ECharts writes its axes in its own typeface, which Kumo has no setting for, so
 * each chart starts in the one the page around it uses. A later option keeps it: Kumo merges options, never replaces them.
 */
export const appCharts: typeof echarts = {
  ...echarts,
  init: (el, theme, opts) => {
    const chart = echarts.init(el, theme, opts);
    if (el) chart.setOption({ textStyle: { fontFamily: getComputedStyle(el).fontFamily } });
    return chart;
  },
};

/** One series in a chart's key. */
export interface KeyItem {
  name: string;
  color: string;
  /** Its latest count or its total, beside the name. */
  value?: string;
}

/** A chart's key: each series by its colour and its name, so colour is never the only signal, with its value when it has one. */
export function ChartKey({ items, className }: { items: readonly KeyItem[]; className?: string }) {
  return (
    <div className={cn("flex flex-wrap gap-x-4 gap-y-1 text-xs text-kumo-subtle", className)}>
      {items.map((i) => (
        <span key={i.name} className="inline-flex min-w-0 items-center gap-1.5">
          <span className="h-[3px] w-3.5 shrink-0 rounded-full" style={{ background: i.color }} />
          <span className="min-w-0 truncate">{i.name}</span>
          {i.value != null && <span className="text-kumo-default tabular-nums">{i.value}</span>}
        </span>
      ))}
    </div>
  );
}

const dayFmt = (ms: number) => new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
const timeFmt = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
/** Days for a multi-day trend; times when every scan so far happened within a day or two. */
const tickFmt = (points: Point[]) => (points.length && Date.parse(points[points.length - 1].at) - Date.parse(points[0].at) < 2 * 86_400_000 ? timeFmt : dayFmt);

/**
 * Severity series colors, checked with the dataviz palette validator for each
 * mode (lightness band, chroma, color-blind and normal-vision separation, and
 * contrast against the card's surface, white and Kumo's dark base).
 * Red and orange for the two urgent levels, then distinct hues, so no two lines
 * collapse for deuteranopes. The legend names every series and shows its
 * current count, so color is never the only signal.
 *
 * Info and unknown are for dashboards, whose results can hold them (the Overview
 * leaves both out): a steel blue, and a quiet mauve that recedes on either
 * surface. All six pass on adjacent pairs in both modes; on every pair, mauve
 * against teal sits in the validator's floor band in light mode (a separation
 * of 6.0), which the legend's names cover.
 */
const SEVERITY_SERIES = {
  light: { critical: "#c62828", high: "#e8740c", medium: "#7b61ff", low: "#2a9d8f", info: "#2a669f", unknown: "#b07bbc" },
  dark: { critical: "#e5484d", high: "#c08a00", medium: "#8e7ff0", low: "#16a08f", info: "#316ca5", unknown: "#924d7d" },
} as const;

export const severityColors = (dark: boolean): Record<string, string> => SEVERITY_SERIES[dark ? "dark" : "light"];
const stampFmt = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/** A trend needs two points; until then say so instead of drawing an empty axis. */
function NotEnough({ points }: { points: Point[] }) {
  return (
    <div className="flex h-[220px] flex-col items-center justify-center gap-1 text-center">
      <div className="text-sm text-kumo-default">The trend appears after the second scan</div>
      <div className="text-xs text-kumo-subtle">{points.length ? "Scans run daily, or click Run scan." : "No scans yet."}</div>
    </div>
  );
}

export function ScoreChart({ points }: { points: Point[] }) {
  const [mode] = useMode();
  if (points.length < 2) return <NotEnough points={points} />;
  const dark = mode === "dark";
  const data = points.filter((p) => p.score != null).map((p) => [Date.parse(p.at), p.score as number] as [number, number]);
  return (
    <TimeseriesChart
      echarts={appCharts}
      isDarkMode={dark}
      height={220}
      gradient
      data={[{ name: "Posture score", data, color: ChartPalette.categorical(0, dark) }]}
      yAxisTickCount={5}
      xAxisTickFormat={tickFmt(points)}
      tooltipTimestampFormat={stampFmt}
      tooltipValueFormat={(v) => `${Math.round(v)} / 100`}
      // Lines at 0 and 100 pin the axis to the full range, so a flat score of 50 sits mid-chart.
      thresholds={[
        { value: 100, color: dark ? "#383835" : "#c3c2b7" },
        { value: 0, color: dark ? "#383835" : "#c3c2b7" },
      ]}
      ariaDescription="Posture score at each scan, out of 100."
    />
  );
}

/** Open findings per severity at each scan. Severity uses the chart palette's semantic colors plus labels in the legend and tooltip. */
export function SeverityChart({ points }: { points: Point[] }) {
  const [mode] = useMode();
  if (points.length < 2) return <NotEnough points={points} />;
  const dark = mode === "dark";
  const colors = severityColors(dark);
  const data = SCORED_SEVERITIES.map((s) => ({
    name: SEVERITY_LABEL[s],
    color: colors[s],
    data: points.map((p) => [Date.parse(p.at), p.counts[s] ?? 0] as [number, number]),
  }));
  return (
    <TimeseriesChart
      echarts={appCharts}
      isDarkMode={dark}
      height={220}
      data={data}
      yAxisMinInterval={1}
      xAxisTickFormat={tickFmt(points)}
      tooltipTimestampFormat={stampFmt}
      ariaDescription="Open findings by severity at each scan."
    />
  );
}

/** Legend with each severity's latest count, so lines are identified by label as well as color. */
export function SeverityLegend({ latest }: { latest?: Partial<Record<string, number>> }) {
  const [mode] = useMode();
  const colors = severityColors(mode === "dark");
  return <ChartKey items={SCORED_SEVERITIES.map((s) => ({ name: SEVERITY_LABEL[s], color: colors[s], value: latest ? String(latest[s] ?? 0) : undefined }))} />;
}

/** Both trend charts, or one line saying when they'll appear. */
export function TrendCharts({
  points,
  latest,
  Card,
}: {
  points: Point[];
  latest: Partial<Record<string, number>>;
  Card: (p: { title: string; actions?: React.ReactNode; children: React.ReactNode }) => React.ReactNode;
}) {
  if (points.length < 2) {
    return <p className="text-sm text-kumo-subtle">Score and severity trends appear after the second scan. Scans run daily, or use Run scan.</p>;
  }
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card title="Posture score">
        <ScoreChart points={points} />
      </Card>
      <Card title="Open findings by severity">
        <div className="mb-2">
          <SeverityLegend latest={latest} />
        </div>
        <SeverityChart points={points} />
      </Card>
    </div>
  );
}

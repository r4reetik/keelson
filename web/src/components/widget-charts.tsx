// A dashboard's charts: bar, line and donut widgets, loaded only when a dashboard
// has one. It registers on echarts/core just what these draw, and draws through Kumo's
// Chart, or its TimeseriesChart for a line on a time axis, with the typeface and the key
// the Overview's charts have (charts.tsx). At most six series or slices are coloured, by
// a key that doesn't depend on the order of the rows (platforms in the pickers' order,
// severities in Keelson's severity colours, anything else by its total); the rest fold
// into one grey "Other". A value is said where it can be read without pointing at it: at
// the end of a bar, beside a slice's name, in the key. Every chart describes itself for
// screen readers, and tooltips use ECharts' plain formatter, never HTML.

import { memo, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import * as echarts from "echarts/core";
import { BarChart, LineChart, PieChart } from "echarts/charts";
import { AriaComponent, GridComponent, LegendComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { Chart, ChartPalette, TimeseriesChart } from "@cloudflare/kumo";
import type { QueryResult } from "../../../src/shared/data/api.ts";
import type { WidgetOptions, WidgetShape } from "../../../src/shared/data/dashboard.ts";
import type { LogicalType } from "../../../src/shared/data/types.ts";
import { pct, useMode } from "../lib.ts";
import { chartData, donutData, formatValue, seriesName, type ChartPalettes, type ChartSeries, type Slice } from "../lib/query.ts";
import { appCharts, ChartKey, severityColors } from "./charts.tsx";

echarts.use([BarChart, LineChart, PieChart, GridComponent, TooltipComponent, LegendComponent, AriaComponent, CanvasRenderer]);

/** A bar that runs across, with the space around it. More of them than the card holds scroll, so each keeps its name. */
const BAR_ROW_PX = 24;
/** The height of the value axis under bars that run across. */
const AXIS_PX = 28;
/** The longest a bar's name gets before it is cut short, at most two fifths of a narrow card; pointing at the bar gives it in full. */
const NAME_PX = 200;
const nameWidth = (width: number) => Math.min(NAME_PX, Math.round(width * 0.4));

/** A mark grows into place once, quickly: a second of ECharts' own would leave a card looking empty. */
const MOTION = { animationDuration: 300 };

/** New rows replace the series and axes drawn before: merged, one that is gone would stay on the chart. */
const REPLACE = { replaceMerge: ["series", "xAxis", "yAxis"] };

const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
const stamp = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const listText = (names: string[]) => (names.length <= 1 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`);

function usePalette(dark: boolean): ChartPalettes {
  return useMemo(
    () => ({ categorical: (i: number) => ChartPalette.categorical(i, dark), other: ChartPalette.text("secondary", dark), severity: severityColors(dark) }),
    [dark],
  );
}

/** Kumo's tooltip surface, for the charts Kumo has no tooltip of its own for. On the body, so a card's edge never cuts it. */
const TOOLTIP = {
  appendTo: "body" as const,
  backgroundColor: "var(--color-kumo-base)",
  borderColor: "var(--color-kumo-line)",
  borderWidth: 1,
  padding: 8,
  textStyle: { color: "var(--text-color-kumo-default)", fontSize: 13 },
  extraCssText: "border-radius: 0.5rem;",
};

/** The line's state before it has two points: a line needs two to be one. */
function OnePoint() {
  return (
    <div className="flex min-h-12 flex-1 flex-col items-center justify-center gap-1 text-center">
      <div className="text-sm text-kumo-default">The line appears after the second point</div>
      <div className="text-xs text-kumo-subtle">There is one point so far.</div>
    </div>
  );
}

interface Size {
  width: number;
  height: number;
}

/** An element's size in pixels, which a chart needs and the card alone knows. */
function useSize() {
  const ref = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<Size>({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => setSize((s) => (s.width === el.clientWidth && s.height === el.clientHeight ? s : { width: el.clientWidth, height: el.clientHeight }));
    read();
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  return { ref, size };
}

/** Whatever room the card has left. The chart is laid over it rather than in it, so it never holds its card at the size it had before. */
function Room({ children }: { children: (size: Size) => ReactNode }) {
  const { ref, size } = useSize();
  return (
    <div ref={ref} className="relative min-h-0 flex-1">
      <div className="absolute inset-0">{size.height > 0 && size.width > 0 && children(size)}</div>
    </div>
  );
}

/** Room for bars that run across: as tall as they are, up to the card's height, and scrolled past it. */
function Lane({ children }: { children: (width: number) => ReactNode }) {
  const { ref, size } = useSize();
  return (
    <div ref={ref} className="min-h-0 flex-1 overflow-y-auto">
      {size.width > 0 && children(size.width)}
    </div>
  );
}

/** A donut with its total in the middle, and beside it (under it in a narrow card) each slice's name, value and share. */
function Donut({ slices, dark, format, label }: { slices: Slice[]; dark: boolean; format: (v: number) => string; label: string }) {
  const total = slices.reduce((t, s) => t + s.value, 0);
  const ring = (size: number) => (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <Chart
        echarts={appCharts}
        isDarkMode={dark}
        height={size}
        optionUpdateBehavior={REPLACE}
        options={{
          ...MOTION,
          aria: { enabled: true, label: { description: `${label}: a donut of ${listText(slices.map((s) => s.name))}, ${format(total)} in all.` } },
          tooltip: { ...TOOLTIP, trigger: "item", valueFormatter: (v) => format(Number(v)) },
          series: [
            {
              type: "pie",
              radius: ["70%", "94%"],
              label: { show: false },
              emphasis: { scale: false },
              // A gap between slices, so neighbours stay apart without colour alone, on either theme's surface.
              padAngle: slices.length > 1 ? 1.5 : 0,
              itemStyle: { borderRadius: 2 },
              data: slices.map((s) => ({ name: s.name, value: s.value, itemStyle: { color: s.color } })),
            },
          ],
        }}
      />
      {size >= 110 && (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center" aria-hidden>
          <span className="text-2xl font-semibold text-kumo-default">{format(total)}</span>
          <span className="text-xs text-kumo-subtle">Total</span>
        </div>
      )}
    </div>
  );
  return (
    <Room>
      {({ width, height }) =>
        width < 340 ? (
          <div className="flex h-full flex-col items-center gap-3 overflow-y-auto">
            {ring(Math.max(80, Math.min(width, height - 56, 220)))}
            <ChartKey className="justify-center" items={slices.map((s) => ({ name: s.name, color: s.color, value: format(s.value) }))} />
          </div>
        ) : (
          <div className="mx-auto flex h-full max-w-xl items-center gap-8 px-2">
            {ring(Math.min(height, width * 0.45, 220))}
            <ul className="m-0 flex max-h-full min-w-0 flex-1 list-none flex-col divide-y divide-kumo-hairline overflow-y-auto p-0 text-sm">
              {slices.map((s) => (
                <li key={s.key} className="flex items-center gap-2 py-2">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: s.color }} aria-hidden />
                  <span className="min-w-0 flex-1 truncate text-kumo-default" title={s.name}>
                    {s.name}
                  </span>
                  <span className="text-kumo-default tabular-nums">{format(s.value)}</span>
                  <span className="w-10 text-right text-kumo-subtle tabular-nums">{total > 0 ? pct(s.value / total) : ""}</span>
                </li>
              ))}
            </ul>
          </div>
        )
      }
    </Room>
  );
}

const sum = (values: ChartSeries["values"]) => values.reduce<number>((t, v) => t + (v ?? 0), 0);
const last = (values: ChartSeries["values"]) => values.findLast((v) => v != null) ?? null;

/** Memoized: a dashboard draws again as each widget's result arrives, and a chart given the same props stays as it is. */
export const WidgetChart = memo(function WidgetChart({
  title,
  result,
  shape,
  types,
  options,
}: {
  title: string;
  result: QueryResult;
  shape: Extract<WidgetShape, { kind: "bar" | "line" | "donut" }>;
  types: readonly (LogicalType | "unknown")[];
  options?: WidgetOptions;
}) {
  const [mode] = useMode();
  const dark = mode === "dark";
  const palette = usePalette(dark);
  const format = (v: number) => formatValue(v, options?.format);
  const what = title || "This chart";

  const donut = useMemo(() => (shape.kind === "donut" ? donutData(result.rows, shape, palette) : null), [shape, result.rows, palette]);
  const data = useMemo(() => (shape.kind === "donut" ? null : chartData(result.rows, shape, types, palette)), [shape, result.rows, types, palette]);
  // The card's own colour, for the gap between a stack's parts: a canvas can't read a CSS variable.
  const probe = useRef<HTMLSpanElement>(null);
  const [surface, setSurface] = useState("transparent");
  // biome-ignore lint/correctness/useExhaustiveDependencies: the surface is another colour in another theme
  useLayoutEffect(() => {
    if (probe.current) setSurface(getComputedStyle(probe.current).backgroundColor);
  }, [mode]);

  if (donut) return <Donut slices={donut} dark={dark} format={format} label={what} />;
  if (!data) return null;
  const several = data.series.length > 1;
  const names = data.series.map((s) => s.name);
  const description = `${what}: ${shape.kind === "line" ? "lines" : "bars"} of ${listText(names)} by ${result.columns[shape.kind === "donut" ? 0 : shape.x]?.name ?? "row"}.`;
  // Counts have no halves, so an axis over whole numbers has none either.
  const whole = options?.format !== "percent" && data.series.every((s) => s.values.every((v) => v == null || Number.isInteger(v)));

  if (shape.kind === "line" && data.time) {
    if (data.xs.length < 2) return <OnePoint />;
    return (
      <>
        {several && (
          <ChartKey
            className="mb-2 shrink-0"
            items={data.series.map((s) => {
              const v = last(s.values);
              return { name: s.name, color: s.color, value: v == null ? undefined : format(v) };
            })}
          />
        )}
        <Room>
          {({ height }) => (
            <TimeseriesChart
              echarts={appCharts}
              isDarkMode={dark}
              height={height}
              type="line"
              data={data.series.map((s) => ({
                name: s.name,
                color: s.color,
                data: data.xs.flatMap((x, i) => (s.values[i] == null ? [] : [[x as number, s.values[i] as number] as [number, number]])),
              }))}
              yAxisMinInterval={whole ? 1 : undefined}
              yAxisTickFormat={format}
              xAxisTickFormat={day}
              tooltipTimestampFormat={stamp}
              tooltipValueFormat={format}
              ariaDescription={description}
              optionUpdateBehavior={REPLACE}
            />
          )}
        </Room>
      </>
    );
  }

  const horizontal = shape.kind === "bar" && !!options?.horizontal;
  const stacked = shape.kind === "bar" && !!options?.stacked;
  const ink = ChartPalette.text("primary", dark);
  // One series that runs across says each value at the end of its bar, so it needs no axis to read them from.
  const labelled = horizontal && !several;
  const category = (width: number) => ({
    type: "category" as const,
    data: data.xs.map((x) => (data.time ? day(x as number) : seriesName(String(x)))),
    axisTick: { show: false },
    axisLine: { show: !horizontal, lineStyle: { color: `${ink}55` } },
    axisLabel: horizontal ? { color: ink, interval: 0, width: nameWidth(width), overflow: "truncate" as const } : { color: ink, hideOverlap: true },
  });
  const value = {
    type: "value" as const,
    show: !labelled,
    ...(whole ? { minInterval: 1 } : {}),
    axisLabel: { color: ink, formatter: (v: number) => format(v) },
    // Kumo's own grid lines (TimeseriesChart), so a bar chart beside a line chart looks the same.
    splitLine: { lineStyle: { type: "dashed" as const, width: 1, color: `${ink}33` } },
  };
  const radius = horizontal ? [0, 4, 4, 0] : [4, 4, 0, 0];
  // The part a stack ends with is another series from bar to bar: the last one that has something there.
  const ends = stacked ? data.xs.map((_, row) => data.series.findLastIndex((s) => !!s.values[row])) : [];
  const chart = ({ width, height }: Size) => (
    <Chart
      echarts={appCharts}
      isDarkMode={dark}
      height={height}
      optionUpdateBehavior={REPLACE}
      options={{
        ...MOTION,
        aria: { enabled: true, label: { description } },
        grid: { left: 0, right: labelled ? 48 : 12, top: horizontal ? 0 : 12, bottom: 0, outerBoundsMode: "same", outerBoundsContain: "axisLabel" },
        tooltip: {
          ...TOOLTIP,
          trigger: "axis",
          axisPointer: { type: shape.kind === "bar" ? "shadow" : "line" },
          valueFormatter: (v) => (v == null ? "None" : format(Number(v))),
        },
        xAxis: horizontal ? value : category(width),
        yAxis: horizontal ? { ...category(width), inverse: true } : value,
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
                data: stacked ? s.values.map((v, row) => (ends[row] === i ? { value: v, itemStyle: { borderRadius: radius } } : v)) : s.values,
                ...(stacked ? { stack: "total" } : {}),
                // Rounded where a bar ends. A stack's parts are kept apart by the card showing between them.
                itemStyle: {
                  color: s.color,
                  borderRadius: stacked ? 0 : radius,
                  ...(stacked && several ? { borderColor: surface, borderWidth: 1 } : {}),
                },
                barMaxWidth: horizontal ? 14 : 24,
                label: labelled
                  ? { show: true, position: "right" as const, color: ink, formatter: (p: { value?: unknown }) => format(Number(p.value)) }
                  : undefined,
              })),
      }}
    />
  );
  // Side by side, each series has a bar of its own in the row, a little closer together than rows are.
  const rowPx = several && !stacked ? BAR_ROW_PX * Math.max(1, data.series.length * 0.75) : BAR_ROW_PX;
  const across = data.xs.length * rowPx + (labelled ? 0 : AXIS_PX);
  return (
    <>
      <span ref={probe} className="hidden bg-kumo-base" aria-hidden />
      {several && (
        <ChartKey
          className="mb-3 shrink-0"
          // A stack's parts add up, so each says how much of it is its own.
          items={data.series.map((s) => ({ name: s.name, color: s.color, value: stacked ? format(sum(s.values)) : undefined }))}
        />
      )}
      {horizontal ? <Lane>{(width) => chart({ width, height: across })}</Lane> : <Room>{chart}</Room>}
    </>
  );
});

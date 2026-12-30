import { useState } from 'react';
import type { HourlyTelemetryPoint } from '../types/security';

interface TelemetryChartProps {
  data: HourlyTelemetryPoint[];
}

export function TelemetryChart({ data }: TelemetryChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const width = 680;
  const height = 210;
  const padLeft = 36;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 28;
  const innerWidth = width - padLeft - padRight;
  const innerHeight = height - padTop - padBottom;

  const maxVal = Math.max(
    100,
    ...data.map((d) => Math.max(d.attacksBlocked, d.aiAnomaliesTriaged, d.piiAttemptsStopped))
  );

  const getX = (index: number) =>
    padLeft + (data.length <= 1 ? 0 : (index / (data.length - 1)) * innerWidth);
  const getY = (val: number) => padTop + innerHeight - (val / maxVal) * innerHeight;

  const buildPath = (values: number[]) =>
    values
      .map((val, idx) => `${idx === 0 ? 'M' : 'L'} ${getX(idx).toFixed(1)} ${getY(val).toFixed(1)}`)
      .join(' ');

  const attackPath = buildPath(data.map((d) => d.attacksBlocked));
  const aiPath = buildPath(data.map((d) => d.aiAnomaliesTriaged));
  const piiPath = buildPath(data.map((d) => d.piiAttemptsStopped));

  const activePoint = hoveredIdx !== null ? data[hoveredIdx] : data[data.length - 1];

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            24-Hour Attack Interception & AI Anomaly Telemetry
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Australian Eastern Time (AEST) · Real-time inline prevention & endpoint AI triage
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-5 text-xs text-slate-300 tabular-nums">
          <span className="inline-flex items-center gap-2">
            <span className="h-0.5 w-4 bg-sky-400 inline-block" aria-hidden="true" />
            AI Anomalies ({activePoint?.aiAnomaliesTriaged ?? 0})
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="h-0.5 w-4 bg-emerald-400 inline-block" aria-hidden="true" />
            Attacks Blocked ({activePoint?.attacksBlocked ?? 0})
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="h-0.5 w-4 bg-amber-400 inline-block" aria-hidden="true" />
            PII Egress Stopped ({activePoint?.piiAttemptsStopped ?? 0})
          </span>
        </div>
      </div>

      <div className="w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-auto block select-none"
          role="img"
          aria-label="24-hour cyber attack interception and AI anomaly chart"
        >
          {[0, 25, 50, 75, 100].map((tick) => {
            const y = getY((tick / 100) * maxVal);
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="#1E293B"
                  strokeWidth="1"
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  className="fill-slate-500 text-[10px] font-mono"
                >
                  {Math.round((tick / 100) * maxVal)}
                </text>
              </g>
            );
          })}

          <path d={aiPath} fill="none" stroke="#38BDF8" strokeWidth="2" />
          <path d={attackPath} fill="none" stroke="#10B981" strokeWidth="2" />
          <path d={piiPath} fill="none" stroke="#F59E0B" strokeWidth="2" />

          {data.map((point, idx) => {
            const x = getX(idx);
            const isHovered = hoveredIdx === idx;
            return (
              <g
                key={point.hourLabel}
                onMouseEnter={() => setHoveredIdx(idx)}
                onMouseLeave={() => setHoveredIdx(null)}
                className="cursor-pointer"
              >
                {isHovered && (
                  <line
                    x1={x}
                    y1={padTop}
                    x2={x}
                    y2={height - padBottom}
                    stroke="#334155"
                    strokeDasharray="3 3"
                    strokeWidth="1"
                  />
                )}
                <circle cx={x} cy={getY(point.aiAnomaliesTriaged)} r={isHovered ? 4.5 : 3} fill="#38BDF8" />
                <circle cx={x} cy={getY(point.attacksBlocked)} r={isHovered ? 4.5 : 3} fill="#10B981" />
                <circle cx={x} cy={getY(point.piiAttemptsStopped)} r={isHovered ? 4.5 : 3} fill="#F59E0B" />
                <rect
                  x={x - innerWidth / (data.length * 2)}
                  y={padTop}
                  width={innerWidth / data.length}
                  height={innerHeight}
                  fill="transparent"
                />
                <text
                  x={x}
                  y={height - 8}
                  textAnchor="middle"
                  className="fill-slate-400 text-[10px] font-mono"
                >
                  {point.hourLabel}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

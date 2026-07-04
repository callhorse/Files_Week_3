#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys, struct, argparse, datetime

SIG = b'\x55\xaa\x0c\xc0'


def load_blob(path):
    raw = open(path, 'rb').read()
    i = raw.find(SIG)
    return raw[i:] if i >= 0 else raw


def parse_tlv(blob):
    """{field_id: [(unix_ts, value), ...]}"""
    n = len(blob)
    markers = []
    i = 0
    while i < n - 6:
        if blob[i] == 0x6a and blob[i+1] == 0x2a and blob[i+2] in (0x6e, 0x6f):
            markers.append(i)
        i += 1
    series = {}
    for k, pos in enumerate(markers):
        ts = struct.unpack('>I', blob[pos:pos+4])[0]
        fid = struct.unpack('>H', blob[pos+4:pos+6])[0]
        vb = blob[pos+6:pos+10]
        if len(vb) < 4:
            vb = vb + b'\x00' * (4 - len(vb))
        val = struct.unpack('>I', vb)[0]
        series.setdefault(fid, []).append((ts, val))
    return series


# Каналы, которые умеем подписывать (по выверке данных прибора 11293).
# Если канала нет в словаре — он всё равно строится с подписью "канал 0xNNNN".
# scale — множитель значения; offset_hours — сдвиг для локального времени.
# ВЕРОЯТНЫЕ подписи по скриншоту системы Toucan (помечены «?»).
# Точного соответствия field_id->величина в данных НЕТ; это гипотеза.
CHANNELS = {
    0x0200: dict(label='CH4 ? (0x0200)',        scale=1.0),
    0x0201: dict(label='Газ ? (0x0201)',        scale=1.0),
    0x0005: dict(label='? (0x0005)',            scale=1.0),
    0x1407: dict(label='Ср.скор.ветра ? (0x1407)', scale=0.01),
    0x1433: dict(label='Вес на крюке ? (0x1433)', scale=1.0),
    0x1434: dict(label='? (0x1434)',            scale=1.0),
    0x1386: dict(label='? (0x1386)',            scale=1.0),
    0x139f: dict(label='? (0x139f)',            scale=1.0),
}


def build_graph(series, out_path, tz_offset_hours=5, top_n=4, min_points=2):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates

    plt.rcParams.update({'font.size': 8, 'font.family': 'DejaVu Sans'})

    # выбираем каналы с наибольшим числом точек (самые информативные)
    ranked = sorted(series.items(), key=lambda kv: len(kv[1]), reverse=True)
    chosen = [fid for fid, pts in ranked if len(pts) >= min_points][:top_n]
    if not chosen:
        chosen = [fid for fid, _ in ranked[:top_n]]

    fig, axes = plt.subplots(len(chosen), 1, figsize=(11, 2.0*len(chosen)+0.5),
                             dpi=150, sharex=True)
    if len(chosen) == 1:
        axes = [axes]

    for ax, fid in zip(axes, chosen):
        pts = sorted(series[fid])
        meta = CHANNELS.get(fid, dict(label=f'Канал 0x{fid:04x}', scale=1.0))
        xs = [datetime.datetime.fromtimestamp(t, datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(hours=tz_offset_hours)
              for t, _ in pts]
        ys = [v * meta['scale'] for _, v in pts]
        ax.plot(xs, ys, color='#1f6fb4', lw=1.0, marker='.', ms=3)
        ax.set_ylabel(f"{meta['label']}\n(n={len(pts)})", fontsize=7, color='black')
        ax.grid(True, lw=0.3, color='#cccccc')
        ax.tick_params(labelsize=6)

    axes[-1].xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))

    # заголовок — только фактические границы времени из самих данных
    all_ts = [t for pts in series.values() for t, _ in pts]
    if all_ts:
        t0 = datetime.datetime.fromtimestamp(min(all_ts), datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(hours=tz_offset_hours)
        t1 = datetime.datetime.fromtimestamp(max(all_ts), datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(hours=tz_offset_hours)
        fig.suptitle(
            f"TNOMeasureLoadView · DataBinary · "
            f"{t0:%Y-%m-%d %H:%M:%S} — {t1:%H:%M:%S}  (UTC+{tz_offset_hours})",
            fontsize=9)

    fig.tight_layout(rect=[0, 0, 1, 0.97])
    fig.savefig(out_path)
    print(f"saved {out_path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('input', nargs='?', default='api_dump/databinary.bin',
                    help='файл с DataBinary (или целый ответ метода)')
    ap.add_argument('--out', default='graph.png')
    ap.add_argument('--tz', type=int, default=5, help='сдвиг локального времени, ч (по умолч. +5)')
    ap.add_argument('--channels', type=int, default=4, help='сколько каналов показать')
    ap.add_argument('--all', action='store_true', help='показать ВСЕ каналы-ряды (с >=2 точками)')
    ap.add_argument('--min-points', type=int, default=2, help='мин. точек в канале для отображения')
    args = ap.parse_args()

    blob = load_blob(args.input)
    print(f"blob bytes: {len(blob)}")
    series = parse_tlv(blob)
    summary = {f'0x{k:x}': len(v) for k, v in sorted(series.items())}
    print("channels found:", summary)
    if not series:
        print("В данных нет распознаваемых каналов (нет маркеров 6A2A6E/6F).")
        sys.exit(1)
    n = 99 if args.all else args.channels
    build_graph(series, args.out, tz_offset_hours=args.tz, top_n=n, min_points=args.min_points)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Parse and validate Windows DefaultHrtfs.bin against the HrtfDspCpu schema
(Audio3D::CreateHrirsFromBinary @ 0x18000a260 and Audio3D::ExtractHrirPersParams @ 0x18000a080).
"""
from __future__ import annotations

import math
import struct
import sys
import uuid
from pathlib import Path

EXPECTED_GUID = uuid.UUID("{a00d3305-5f2b-4158-9dee-edb90d9e2208}")
DEFAULT_BIN_PATH = Path(__file__).resolve().parent.parent / "binaries" / "DefaultHrtfs.bin"


def main() -> int:
    bin_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_BIN_PATH
    data = bin_path.read_bytes()
    total_len = len(data)
    if total_len < 44:
        raise ValueError(f"File too small: {total_len}")

    guid = uuid.UUID(bytes_le=data[:16])
    if guid != EXPECTED_GUID:
        raise ValueError(f"Unexpected GUID: {guid} != {EXPECTED_GUID}")

    sample_rate, num_points, hrir_length, aux_param, f1, f2, f3 = struct.unpack_from("<4I3f", data, 16)
    offset = 44

    dirs_size = num_points * 12
    delays_size = num_points * 4
    hrir_ear_size = num_points * hrir_length * 4

    dirs_end = offset + dirs_size
    delays_end = dirs_end + delays_size
    left_end = delays_end + hrir_ear_size
    right_end = left_end + hrir_ear_size

    if right_end != total_len:
        raise ValueError(f"Parsed size mismatch: {right_end} != {total_len}")

    dirs = list(struct.iter_unpack("<3f", data[offset:dirs_end]))
    delays = struct.unpack(f"<{num_points}f", data[dirs_end:delays_end])
    left_hrirs = struct.unpack(f"<{num_points * hrir_length}f", data[delays_end:left_end])
    right_hrirs = struct.unpack(f"<{num_points * hrir_length}f", data[left_end:right_end])

    # Validate finiteness
    all_floats = (
        [f1, f2, f3]
        + [c for d in dirs for c in d]
        + list(delays)
        + list(left_hrirs)
        + list(right_hrirs)
    )
    if not all(math.isfinite(x) for x in all_floats):
        raise ValueError("Non-finite float detected in DefaultHrtfs.bin")

    xs = [d[0] for d in dirs]
    ys = [d[1] for d in dirs]
    zs = [d[2] for d in dirs]
    norms = [math.sqrt(x * x + y * y + z * z) for x, y, z in dirs]

    # Convert Cartesian arrival direction (x, y, z) to spherical angles for reporting
    # Check both standard conventions (azimuth in atan2 and elevation via asin)
    az_deg = [math.degrees(math.atan2(y, x)) for x, y, _ in dirs]
    el_deg = [math.degrees(math.asin(max(-1.0, min(1.0, z / n)))) if n > 0 else 0.0 for (_, _, z), n in zip(dirs, norms)]

    print(f"file={bin_path.name}")
    print(f"total_bytes={total_len}")
    print(f"parsed_bytes={right_end}")
    print(f"guid={{{guid}}}")
    print(f"sample_rate_hz={sample_rate}")
    print(f"grid_points={num_points}")
    print(f"hrir_taps_per_ear={hrir_length}")
    print(f"aux_uint32={aux_param}")
    print(f"header_floats=({f1:.6f}, {f2:.6f}, {f3:.6f})")
    print(f"direction_norm_range=({min(norms):.6f}, {max(norms):.6f})")
    print(f"x_range=({min(xs):.6f}, {max(xs):.6f}) y_range=({min(ys):.6f}, {max(ys):.6f}) z_range=({min(zs):.6f}, {max(zs):.6f})")
    print(f"azimuth_atan2_yx_deg_range=({min(az_deg):.2f}, {max(az_deg):.2f})")
    print(f"elevation_z_deg_range=({min(el_deg):.2f}, {max(el_deg):.2f})")
    print(f"per_point_float_array_range=({min(delays):.6f}, {max(delays):.6f})")
    print(f"left_hrir_range=({min(left_hrirs):.6f}, {max(left_hrirs):.6f})")
    print(f"right_hrir_range=({min(right_hrirs):.6f}, {max(right_hrirs):.6f})")
    print(f"first_5_directions={dirs[:5]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

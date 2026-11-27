"""Passively sample local wall time and elapsed time during authorization preflight."""
import argparse
import json
import time


def sample(seconds):
    if not 1 <= seconds <= 300:
        raise ValueError('sample duration must be between 1 and 300 seconds')
    prior_boot = start = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    prior_wall = time.time_ns()
    negative = []
    count = largest_difference = 0
    while prior_boot - start < seconds * 1_000_000_000:
        time.sleep(0.02)
        wall = time.time_ns()
        boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        wall_delta, boot_delta = wall - prior_wall, boot - prior_boot
        if boot_delta <= 0:
            raise RuntimeError('elapsed clock did not advance')
        count += 1
        largest_difference = max(largest_difference, abs(wall_delta - boot_delta))
        if wall_delta < 0:
            negative.append({'realtime_delta_ns': wall_delta, 'boottime_delta_ns': boot_delta})
        prior_wall, prior_boot = wall, boot
    return {'samples': count, 'duration_ns': prior_boot - start, 'negative_realtime_steps': negative,
            'max_absolute_wall_boot_delta_ns': largest_difference}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds', type=int, default=120)
    result = sample(parser.parse_args().seconds)
    print(json.dumps(result))
    raise SystemExit(1 if result['negative_realtime_steps'] else 0)

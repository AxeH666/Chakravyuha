package org.chakravyuh.camera;

final class PhotoTiming {
    private PhotoTiming() {}

    static long claimDeadline(long sent, long received, long signedBudgetMs, long wallBudgetMs) {
        if (signedBudgetMs <= 0 || signedBudgetMs > 4000 || wallBudgetMs <= 0
                || received < sent || received - sent >= signedBudgetMs) {
            return -1;
        }
        return Math.min(sent + signedBudgetMs, received + wallBudgetMs);
    }

    static boolean pulseFresh(long now, long deadline, long pulseSentLowerBound) {
        return pulseSentLowerBound != Long.MIN_VALUE && now >= pulseSentLowerBound
                && now - pulseSentLowerBound <= 300 && now < deadline;
    }

    static final class PulseWindow {
        private final long deadline;
        private final long readyBy;
        private boolean lost;
        private long latest = Long.MIN_VALUE;
        private int previousRemaining = 4000;

        PulseWindow(long deadline, long readyBy) {
            this.deadline = deadline;
            this.readyBy = readyBy;
        }

        synchronized boolean observe(long now, int remaining) {
            if (!pending(now) || remaining <= 0 || remaining > previousRemaining
                    || !pulseFresh(now, deadline, deadline - remaining)) {
                lost = true;
                return false;
            }
            latest = deadline - remaining;
            previousRemaining = remaining;
            return true;
        }

        synchronized boolean pending(long now) {
            if (now >= deadline || (latest == Long.MIN_VALUE ? now >= readyBy : !pulseFresh(now, deadline, latest))) {
                lost = true;
            }
            return !lost;
        }

        synchronized boolean live(long now) {
            return pending(now) && latest != Long.MIN_VALUE;
        }

        synchronized void close() {
            lost = true;
        }
    }
}

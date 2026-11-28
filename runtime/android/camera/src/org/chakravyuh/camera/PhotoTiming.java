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

    enum WatchState { WAITING, LIVE, LOST }

    static WatchState watchState(WatchState previous, long now, long readyBy, boolean pending, boolean active) {
        if (previous == WatchState.LOST || !pending) return WatchState.LOST;
        if (active && (previous == WatchState.LIVE || now < readyBy)) return WatchState.LIVE;
        if (previous == WatchState.LIVE || now >= readyBy) return WatchState.LOST;
        return WatchState.WAITING;
    }
}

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
}

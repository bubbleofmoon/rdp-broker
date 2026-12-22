package io.github.bubbleofmoon.rdpbroker;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class RuleRefresh extends JobService {
    private static final int JOB = 1138;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Future<?> running;

    static void schedule(Context context, JSONObject info) {
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        if (info.optLong("next") == 0) {
            scheduler.cancel(JOB);
            return;
        }
        long delay = Math.max(60_000L, info.optLong("next") * 1000L - System.currentTimeMillis());
        JobInfo job =
                new JobInfo.Builder(JOB, new ComponentName(context, RuleRefresh.class))
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        .setPersisted(true)
                        .setMinimumLatency(delay)
                        .build();
        scheduler.schedule(job);
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        running =
                worker.submit(
                        () -> {
                            Account account = new Account(this);
                            try {
                                account.rules.refresh(false);
                            } catch (Exception ignored) {
                                /* last valid list is retained */
                            }
                            if (Thread.currentThread().isInterrupted()) return;
                            try {
                                JSONObject info = new JSONObject(account.rules.snapshot());
                                jobFinished(params, false);
                                schedule(this, info);
                            } catch (Exception failure) {
                                jobFinished(params, true);
                            }
                        });
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        if (running != null) running.cancel(true);
        return true;
    }

    @Override
    public void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}

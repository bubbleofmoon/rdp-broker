package io.github.bubbleofmoon.rdpbroker;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.service.quicksettings.TileService;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;

import io.rdpbroker.bridge.Bridge;
import io.rdpbroker.bridge.Platform;
import io.rdpbroker.bridge.Session;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public final class BrokerVpn extends VpnService {
    static final String START = "broker.connect";
    static final String RESUME = "broker.resume";
    static final String STOP = "broker.stop";
    private static final String CHANNEL = "connection";

    enum State {
        IDLE("未连接", false),
        CONNECTING("正在连接", true),
        ONLINE("已连接", true),
        RECOVERING("正在重连", true),
        STOPPING("正在断开", true),
        PAUSED("已暂停", false),
        REVOKED("需要 VPN 授权", false),
        FAILED("连接失败", false),
        OLD("请升级服务端", false);
        final String label;
        final boolean busy;

        State(String label, boolean busy) {
            this.label = label;
            this.busy = busy;
        }
    }

    static volatile State status = State.IDLE;
    static volatile boolean managed;
    static volatile String activeRevision = "";
    private static volatile BrokerVpn owner;

    private final ScheduledExecutorService control = Executors.newSingleThreadScheduledExecutor();
    private final AtomicBoolean closing = new AtomicBoolean();
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicReference<Session> session = new AtomicReference<>();
    private final AtomicReference<ParcelFileDescriptor> tun = new AtomicReference<>();
    private final AtomicBoolean networkChanged = new AtomicBoolean();
    private ConnectivityManager connectivity;
    private Account account;
    private volatile Network physical;
    private boolean registered;
    private int delay = 1;

    static void request(Context context, String action) {
        Intent request = new Intent(context, BrokerVpn.class).setAction(action);
        if (STOP.equals(action)) {
            BrokerVpn current = owner;
            if (current != null) current.end(State.PAUSED, true);
        } else context.startForegroundService(request);
    }

    private final ConnectivityManager.NetworkCallback networkEvents =
            new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    Network old = physical;
                    physical = network;
                    if (old != null && !network.equals(old) && status == State.ONLINE)
                        networkChanged.set(true);
                }

                @Override
                public void onLost(Network network) {
                    if (network.equals(physical)) {
                        physical = null;
                        networkChanged.set(true);
                    }
                }
            };

    // The VPN transport's own sockets must not reenter the VPN.
    private final Platform network =
            new Platform() {
                @Override
                public boolean protect(int fd) {
                    return !closing.get() && BrokerVpn.this.protect(fd);
                }

                @Override
                public String resolve(String host) {
                    try {
                        Network n = physical;
                        if (n == null) {
                            for (Network candidate : connectivity.getAllNetworks()) {
                                NetworkCapabilities caps =
                                        connectivity.getNetworkCapabilities(candidate);
                                if (caps != null
                                        && caps.hasCapability(
                                                NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                                        && caps.hasCapability(
                                                NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                                    n = candidate;
                                    break;
                                }
                            }
                        }
                        if (n == null) return "";
                        InetAddress[] all = n.getAllByName(host);
                        return all.length == 0 ? "" : all[0].getHostAddress();
                    } catch (Exception failure) {
                        return "";
                    }
                }
            };

    @Override
    public void onCreate() {
        super.onCreate();
        account = new Account(this);
        owner = this;
        connectivity = getSystemService(ConnectivityManager.class);
        getSystemService(NotificationManager.class)
                .createNotificationChannel(
                        new NotificationChannel(
                                CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? "" : intent.getAction();
        managed = isAlwaysOn() || isLockdownEnabled();
        if (STOP.equals(action)) {
            end(State.PAUSED, true);
            return START_NOT_STICKY;
        }
        if (closing.get()) return START_NOT_STICKY;
        if (!started.compareAndSet(false, true)) return keepAliveFlag();
        if (START.equals(action)) account.pause(false);
        try {
            publish(State.CONNECTING);
            if (!account.hasLink() || prepare(this) != null) {
                end(State.REVOKED, true);
                return START_NOT_STICKY;
            }
            if (!managed && !START.equals(action) && !account.mayRecover()) {
                end(State.PAUSED, true);
                return START_NOT_STICKY;
            }
            NetworkRequest req =
                    new NetworkRequest.Builder()
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            .build();
            connectivity.registerNetworkCallback(req, networkEvents);
            registered = true;
            control.execute(this::begin);
        } catch (RuntimeException error) {
            end(State.FAILED, false);
        }
        return keepAliveFlag();
    }

    private int keepAliveFlag() {
        return managed || account.mayRecover() ? START_STICKY : START_NOT_STICKY;
    }

    private void begin() {
        try {
            try {
                account.rules.refresh(false);
            } catch (Exception ignored) {
                /* use prior valid snapshot */
            }
            if (closing.get()) return;
            JSONObject rules = new JSONObject(account.rules.snapshot());
            RuleRefresh.schedule(this, rules);
            Session next = Bridge.newSession(account.read(), network);
            session.set(next);
            if (closing.get()) {
                next.close();
                return;
            }
            connect(false);
        } catch (Exception problem) {
            end(State.FAILED, false);
        }
    }

    private void connect(boolean reset) {
        Session current = session.get();
        if (closing.get() || current == null) return;
        try {
            if (reset) current.networkChanged();
            else current.connect();
        } catch (Exception unavailable) {
            if ("tcp_only".equals(current.state())) {
                end(State.OLD, false);
                return;
            }
            recover();
            return;
        }
        if (closing.get()) return;
        try {
            if (tun.get() == null) establishInterface(current);
            if (closing.get()) return;
            delay = 1;
            publish(State.ONLINE);
            control.schedule(this::check, 2, TimeUnit.SECONDS);
        } catch (Exception failure) {
            end(State.FAILED, false);
        }
    }

    private void check() {
        if (closing.get()) return;
        managed = isAlwaysOn() || isLockdownEnabled();
        Session current = session.get();
        boolean change = networkChanged.getAndSet(false);
        if (change && (managed || account.mayRecover())) {
            publish(State.RECOVERING);
            connect(true);
        } else if (current == null || !"connected".equals(current.state())) {
            recover();
        } else control.schedule(this::check, 2, TimeUnit.SECONDS);
    }

    private void recover() {
        if (closing.get()) return;
        if (!managed && !account.mayRecover()) {
            end(State.FAILED, false);
            return;
        }
        publish(State.RECOVERING);
        int wait = delay;
        delay = Math.min(30, delay * 2);
        control.schedule(
                () -> {
                    if (managed || account.mayRecover()) connect(false);
                    else end(State.PAUSED, false);
                },
                wait,
                TimeUnit.SECONDS);
    }

    private void establishInterface(Session current) throws Exception {
        JSONObject snapshot = new JSONObject(account.rules.snapshot());
        JSONArray routes = snapshot.getJSONArray("routes");
        Builder builder =
                new Builder()
                        .setSession("RDP Broker")
                        .setMtu((int) Bridge.MTU)
                        .addAddress("198.18.0.10", 32)
                        .addAddress("fd77:5244:5000::10", 128)
                        .addDnsServer("1.1.1.1")
                        .setBlocking(true)
                        .setMetered(false);
        if (routes.length() == 0) throw new IllegalStateException();
        for (int i = 0; i < routes.length(); i++) {
            String[] route = routes.getString(i).split("/", 2);
            builder.addRoute(route[0], Integer.parseInt(route[1]));
        }
        // The OS routes unmatched destinations outside the tunnel only when
        // requested by an explicitly confirmed split policy.
        if (snapshot.getBoolean("rules")) {
            builder.allowFamily(OsConstants.AF_INET);
            builder.allowFamily(OsConstants.AF_INET6);
        }
        ParcelFileDescriptor device = builder.establish();
        if (device == null) throw new IllegalStateException();
        tun.set(device);
        if (closing.get()) {
            device.close();
            return;
        }
        activeRevision = snapshot.getString("revision");
        new Thread(() -> pumpInput(current, device), "broker-tun-in").start();
        new Thread(() -> pumpOutput(current, device), "broker-tun-out").start();
    }

    private void pumpInput(Session current, ParcelFileDescriptor device) {
        byte[] frame = new byte[65535];
        StructPollfd poll = new StructPollfd();
        poll.fd = device.getFileDescriptor();
        poll.events = (short) OsConstants.POLLIN;
        try {
            while (!closing.get()) {
                if (Os.poll(new StructPollfd[] {poll}, 750) == 0) continue;
                int n = Os.read(poll.fd, frame, 0, frame.length);
                if (n <= 0) break;
                current.inject(Arrays.copyOf(frame, n));
            }
        } catch (Exception closed) {
            /* shared shutdown */
        }
        if (!closing.get()) end(State.FAILED, false);
    }

    private void pumpOutput(Session current, ParcelFileDescriptor device) {
        try {
            while (!closing.get()) {
                byte[] frame = current.next();
                if (frame == null || frame.length == 0 || closing.get()) break;
                if (Os.write(device.getFileDescriptor(), frame, 0, frame.length) != frame.length)
                    break;
            }
        } catch (Exception closed) {
            /* shared shutdown */
        }
        if (!closing.get()) end(State.FAILED, false);
    }

    private synchronized void publish(State state) {
        if (owner != this || closing.get()) return;
        status = state;
        notifyTile();
        PendingIntent open =
                PendingIntent.getActivity(
                        this,
                        0,
                        new Intent(this, MainActivity.class),
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder n =
                new Notification.Builder(this, CHANNEL)
                        .setSmallIcon(R.drawable.tile)
                        .setContentTitle("RDP Broker")
                        .setContentText(state.label)
                        .setOnlyAlertOnce(true)
                        .setOngoing(true)
                        .setContentIntent(open);
        if (!managed) {
            PendingIntent disconnect =
                    PendingIntent.getService(
                            this,
                            1,
                            new Intent(this, BrokerVpn.class).setAction(STOP),
                            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            n.addAction(new Notification.Action.Builder(null, "断开", disconnect).build());
        }
        startForeground(71, n.build());
    }

    private void notifyTile() {
        TileService.requestListeningState(this, new ComponentName(this, VpnTile.class));
    }

    private synchronized void end(State result, boolean explicit) {
        if (owner != this || closing.get()) return;
        if (explicit && result == State.PAUSED && (isAlwaysOn() || isLockdownEnabled())) {
            managed = true;
            return;
        }
        if (explicit) account.pause(true);
        closing.set(true);
        status = State.STOPPING;
        notifyTile();
        if (registered) {
            registered = false;
            try {
                connectivity.unregisterNetworkCallback(networkEvents);
            } catch (IllegalArgumentException ignored) {
            }
        }
        control.shutdownNow();
        new Thread(
                        () -> {
                            ParcelFileDescriptor fd = tun.getAndSet(null);
                            if (fd != null)
                                try {
                                    fd.close();
                                } catch (Exception ignored) {
                                }
                            Session active = session.getAndSet(null);
                            if (active != null) active.close();
                            getMainExecutor()
                                    .execute(
                                            () -> {
                                                if (owner != this) return;
                                                owner = null;
                                                status = result;
                                                activeRevision = "";
                                                managed = false;
                                                notifyTile();
                                                stopForeground(STOP_FOREGROUND_REMOVE);
                                                stopSelf();
                                            });
                        },
                        "broker-shutdown")
                .start();
    }

    @Override
    public void onRevoke() {
        end(State.REVOKED, true);
    }

    @Override
    public void onDestroy() {
        end(State.IDLE, false);
        super.onDestroy();
    }
}

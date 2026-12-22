package io.github.bubbleofmoon.rdpbroker;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.StatusBarManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.integration.android.IntentIntegrator;
import com.google.zxing.integration.android.IntentResult;

import io.rdpbroker.bridge.Bridge;

import org.json.JSONObject;

import java.text.DateFormat;
import java.util.Date;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public final class MainActivity extends Activity {
    private static final int TEAL = 0xff00695d,
            INK = 0xff102f34,
            MUTED = 0xff51656b,
            MINT = 0xffd8f5ea;
    private static final int AUTH = 42;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService tasks = Executors.newSingleThreadExecutor();
    private Account account;
    private TextView status, caption, endpoint, rulesInfo, modeNote, autoNote;
    private Button global, byRule, delete, scan, paste, refresh;
    private Switch automatic;
    private PowerButton power;
    private String revision = "";
    private String routeID = "";
    private long refreshHours = 24;
    private boolean subscribed;
    private boolean configuredRules;
    private boolean byRules;

    private final Runnable tick =
            new Runnable() {
                @Override
                public void run() {
                    render();
                    ui.postDelayed(this, 700);
                }
            };

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        account = new Account(this);
        ScrollView page = new ScrollView(this);
        page.setFillViewport(true);
        LinearLayout content = column(0);
        content.setPadding(dp(20), dp(20), dp(20), dp(28));
        page.addView(content);
        if (Build.VERSION.SDK_INT >= 30)
            page.setOnApplyWindowInsetsListener(
                    (v, insets) -> {
                        android.graphics.Insets bars =
                                insets.getInsets(
                                        android.view.WindowInsets.Type.systemBars()
                                                | android.view.WindowInsets.Type.displayCutout());
                        v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                        return insets;
                    });
        setContentView(page);

        LinearLayout brand = row(content);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.appmark);
        brand.addView(logo, new LinearLayout.LayoutParams(dp(34), dp(34)));
        TextView name = text("RDP Broker", 22, INK, true);
        name.setPadding(dp(10), 0, 0, 0);
        brand.addView(name, weight());
        Button options = button("VPN 设置", false, v -> vpnSettings());
        brand.addView(options);

        LinearLayout connection = card(content, INK);
        connection.setGravity(Gravity.CENTER_HORIZONTAL);
        status = text("未连接", 23, Color.WHITE, true);
        connection.addView(status);
        power = new PowerButton();
        power.setOnClickListener(v -> toggle());
        connection.addView(power, new LinearLayout.LayoutParams(dp(148), dp(148)));
        caption = text("", 14, 0xffd1e6e4, false);
        caption.setGravity(Gravity.CENTER);
        connection.addView(caption);

        LinearLayout profile = card(content, Color.WHITE);
        LinearLayout details = row(profile);
        details.addView(text("服务器", 17, INK, true), weight());
        delete = button("移除", false, v -> removeLink());
        details.addView(delete);
        endpoint = text("尚未导入连接", 15, MUTED, false);
        endpoint.setTextIsSelectable(false);
        profile.addView(endpoint);
        space(profile, 12);
        LinearLayout buttons = row(profile);
        scan = button("扫描二维码", true, v -> scan());
        paste = button("粘贴链接", false, v -> paste());
        buttons.addView(scan, weight());
        gap(buttons);
        buttons.addView(paste, weight());

        LinearLayout route = card(content, Color.WHITE);
        route.addView(text("流量模式", 17, INK, true));
        space(route, 12);
        LinearLayout selector = row(route);
        global = button("全局", true, v -> selectMode(false));
        byRule = button("规则", false, v -> selectMode(true));
        selector.addView(global, weight());
        gap(selector);
        selector.addView(byRule, weight());
        modeNote = text("", 13, MUTED, false);
        route.addView(modeNote);
        rulesInfo = text("", 13, MUTED, false);
        route.addView(rulesInfo);
        space(route, 10);
        LinearLayout manage = row(route);
        manage.addView(button("管理规则", false, v -> ruleEditor()), weight());
        gap(manage);
        refresh =
                button(
                        "立即更新",
                        false,
                        v ->
                                run(
                                        () -> {
                                            account.rules.refresh(true);
                                            return "规则已更新";
                                        },
                                        this::finished));
        manage.addView(refresh, weight());

        LinearLayout recovery = card(content, Color.WHITE);
        automatic = new Switch(this);
        automatic.setText("自动唤醒");
        automatic.setTextSize(17);
        automatic.setTextColor(INK);
        automatic.setTypeface(Typeface.DEFAULT_BOLD);
        automatic.setMinimumHeight(dp(48));
        automatic.setChecked(account.automatic());
        recovery.addView(automatic);
        autoNote = text("", 13, MUTED, false);
        recovery.addView(autoNote);
        automatic.setOnCheckedChangeListener(
                (v, checked) -> {
                    account.automatic(checked);
                    render();
                });
        if (Build.VERSION.SDK_INT >= 33) {
            space(recovery, 10);
            recovery.addView(
                    button(
                            "添加快捷设置开关",
                            false,
                            v ->
                                    getSystemService(StatusBarManager.class)
                                            .requestAddTileService(
                                                    new ComponentName(this, VpnTile.class),
                                                    "RDP Broker",
                                                    Icon.createWithResource(this, R.drawable.tile),
                                                    getMainExecutor(),
                                                    result ->
                                                            hint(
                                                                    result
                                                                                    == StatusBarManager
                                                                                            .TILE_ADD_REQUEST_RESULT_TILE_ADDED
                                                                            ? "开关已添加"
                                                                            : "请在快捷设置中查看开关"))));
        }
        space(content, 14);
        content.addView(
                text("仅支持本项目的连接链接。VPN 使用服务器转发 TCP 和 UDP，部分系统流量由 Android 管理。", 12, MUTED, false));
        updateDetails();
    }

    private void vpnSettings() {
        startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
    }

    @Override
    protected void onResume() {
        super.onResume();
        ui.removeCallbacks(tick);
        ui.post(tick);
        updateDetails();
    }

    @Override
    protected void onPause() {
        ui.removeCallbacks(tick);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        tasks.shutdownNow();
        super.onDestroy();
    }

    private void render() {
        BrokerVpn.State live = BrokerVpn.status;
        boolean has = account.hasLink();
        boolean canEdit = !live.busy && !BrokerVpn.managed;
        status.setText(
                live == BrokerVpn.State.IDLE && account.paused() && account.automatic() && has
                        ? "已暂停"
                        : live.label);
        String message;
        if (BrokerVpn.managed) message = "系统常开 VPN 已启用，点按打开系统设置";
        else if (!has) message = "扫码或粘贴链接，导入后手动连接";
        else if (live == BrokerVpn.State.FAILED) message = "检查网络、服务端和链接后点按重试";
        else if (live == BrokerVpn.State.OLD) message = "手机 VPN 需要 v0.7.0 或更高的服务端";
        else if (live == BrokerVpn.State.ONLINE && !routeID.equals(BrokerVpn.activeRevision))
            message = "新规则将在下次连接时生效";
        else message = live.busy ? "点按断开并暂停自动恢复" : "点按连接";
        caption.setText(message);
        power.setContentDescription(
                BrokerVpn.managed ? "系统 VPN 设置" : live.busy ? "断开 VPN" : "连接 VPN");
        power.setEnabled(live != BrokerVpn.State.STOPPING);
        power.invalidate();
        delete.setVisibility(has ? View.VISIBLE : View.GONE);
        delete.setEnabled(canEdit);
        scan.setEnabled(canEdit);
        paste.setEnabled(canEdit);
        automatic.setEnabled(!BrokerVpn.managed && has);
        autoNote.setText(
                BrokerVpn.managed
                        ? "常开和禁止绕过由系统管理。"
                        : !automatic.isChecked()
                                ? "默认手动连接，断开后不会自行启动。"
                                : account.paused()
                                        ? "已暂停。下次手动连接后才恢复自动重连。"
                                        : "断线或切换网络后重连。手动断开后暂停，直到下次主动连接。");
    }

    private void updateDetails() {
        if (tasks.isShutdown()) return;
        tasks.execute(
                () -> {
                    String host = "尚未导入连接";
                    try {
                        if (account.hasLink()) host = Bridge.previewLink(account.read());
                    } catch (Exception problem) {
                        host = "请重新导入连接";
                    }
                    String display = host;
                    try {
                        JSONObject data = new JSONObject(account.rules.snapshot());
                        RuleRefresh.schedule(this, data);
                        ui.post(
                                () -> {
                                    if (isDestroyed()) return;
                                    endpoint.setText(display);
                                    byRules = data.optBoolean("rules");
                                    revision = data.optString("revision");
                                    routeID = data.optString("routeID");
                                    refreshHours = data.optLong("hours", 24);
                                    subscribed = data.optLong("next") > 0;
                                    configuredRules = data.optBoolean("ready");
                                    styleButton(global, !byRules);
                                    styleButton(byRule, byRules);
                                    modeNote.setText(
                                            (byRules
                                                            ? "按系统网段选择 IPv4 和 IPv6，未命中走 "
                                                                    + data.optJSONObject("stats")
                                                                            .optString("fallback")
                                                                    + "。"
                                                            : "IPv4 和 IPv6 默认交给 VPN，内网访问可能受限。")
                                                    + "DNS 通过 VPN 发送到 1.1.1.1。连接中变更的设置在下次连接时生效。");
                                    String src = data.optString("source");
                                    String info =
                                            src.isEmpty()
                                                    ? (configuredRules ? "本地网段规则" : "未设置规则")
                                                    : src;
                                    if (data.optLong("last") > 0)
                                        info += " · 上次保存 " + date(data.optLong("last"));
                                    if (data.optLong("next") > 0)
                                        info += "\n计划检查 " + date(data.optLong("next")) + "，系统可能延后";
                                    if (!data.optString("error").isEmpty()) info += "\n更新失败，仍使用上一版";
                                    rulesInfo.setText(info);
                                    refresh.setEnabled(!src.isEmpty());
                                    render();
                                });
                    } catch (Exception bad) {
                        ui.post(
                                () -> {
                                    if (!isDestroyed()) {
                                        endpoint.setText(display);
                                        rulesInfo.setText("无法读取已保存的规则，请检查本机存储");
                                    }
                                });
                    }
                });
    }

    private String date(long seconds) {
        return DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                .format(new Date(seconds * 1000));
    }

    private void toggle() {
        if (BrokerVpn.managed) {
            vpnSettings();
            return;
        }
        if (BrokerVpn.status.busy) {
            BrokerVpn.request(this, BrokerVpn.STOP);
            return;
        }
        if (!account.hasLink()) {
            paste();
            return;
        }
        Intent permission = VpnService.prepare(this);
        if (permission != null) startActivityForResult(permission, AUTH);
        else connect();
    }

    private void connect() {
        try {
            BrokerVpn.request(this, BrokerVpn.START);
            if (Build.VERSION.SDK_INT >= 33
                    && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                            != PackageManager.PERMISSION_GRANTED)
                requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 43);
        } catch (RuntimeException e) {
            hint("无法启动 VPN，请检查系统设置");
        }
    }

    private void scan() {
        new IntentIntegrator(this)
                .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                .setBeepEnabled(false)
                .setBarcodeImageEnabled(false)
                .setOrientationLocked(false)
                .setPrompt("扫描私密连接二维码")
                .initiateScan();
    }

    @Override
    protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code == AUTH) {
            if (result == RESULT_OK && VpnService.prepare(this) == null) connect();
            else hint("没有 VPN 权限，未连接");
            return;
        }
        IntentResult read = IntentIntegrator.parseActivityResult(code, result, data);
        if (read != null && read.getContents() != null) confirmLink(read.getContents());
    }

    private void paste() {
        EditText input = field("rdpbroker://…", false);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setSingleLine(true);
        LinearLayout pane = column(20);
        pane.addView(input);
        new AlertDialog.Builder(this)
                .setTitle("粘贴私密链接")
                .setView(pane)
                .setPositiveButton(
                        "预览",
                        (d, w) -> {
                            String s = input.getText().toString();
                            input.setText("");
                            confirmLink(s);
                        })
                .setNegativeButton("取消", null)
                .show();
    }

    private void confirmLink(String raw) {
        String uri = raw.trim();
        String label;
        try {
            label = Bridge.previewLink(uri);
        } catch (Exception bad) {
            hint("链接无效，需要正确的证书指纹");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("保存此连接？")
                .setMessage(label + "\n\n凭据将由 Android 密钥库保护。保存后点按连接，再由系统授权 VPN。")
                .setPositiveButton(
                        "保存",
                        (d, w) -> {
                            if (BrokerVpn.status.busy) {
                                hint("请先断开");
                                return;
                            }
                            run(
                                    () -> {
                                        account.save(uri);
                                        return "连接已保存";
                                    },
                                    this::finished);
                        })
                .setNegativeButton("取消", null)
                .show();
    }

    private void removeLink() {
        new AlertDialog.Builder(this)
                .setTitle("移除本机连接？")
                .setMessage("清除保存的链接和自动连接设置。规则订阅可在规则页面单独移除。")
                .setNegativeButton("取消", null)
                .setPositiveButton(
                        "移除",
                        (d, w) ->
                                run(
                                        () -> {
                                            if (BrokerVpn.status.busy)
                                                throw new IllegalStateException();
                                            account.remove();
                                            return "已移除连接";
                                        },
                                        s -> {
                                            automatic.setChecked(false);
                                            finished(s);
                                        }))
                .show();
    }

    private void selectMode(boolean useRules) {
        if (useRules && !configuredRules) {
            ruleEditor();
            return;
        }
        run(
                () -> {
                    account.rules.selectRules(useRules);
                    return "模式已保存";
                },
                this::finished);
    }

    private void ruleEditor() {
        LinearLayout content = column(20);
        ScrollView box = new ScrollView(this);
        box.addView(content);
        content.addView(
                text(
                        "填写 HTTPS 地址或粘贴一份规则。系统只启用完整的 IP 网段列表。域名和 GFWList 仅可预览，例外和未知条件不会被删除。",
                        14,
                        MUTED,
                        false));
        EditText url = field("https://…", false),
                body = field("IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY", true),
                hours = field("刷新间隔（1–168 小时）", false);
        url.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        hours.setInputType(InputType.TYPE_CLASS_NUMBER);
        hours.setText(Long.toString(refreshHours));
        content.addView(url);
        content.addView(body);
        content.addView(text("订阅刷新间隔（小时）", 14, MUTED, false));
        content.addView(hours);
        if (subscribed) {
            String seen = revision;
            Button scheduleOnly =
                    button(
                            "仅调整现有订阅间隔",
                            false,
                            v -> {
                                long interval;
                                try {
                                    interval = Long.parseLong(hours.getText().toString());
                                } catch (NumberFormatException bad) {
                                    interval = 0;
                                }
                                if (interval < 1 || interval > 168) {
                                    hint("请输入 1 到 168 之间的小时数");
                                    return;
                                }
                                long selected = interval;
                                run(
                                        () -> {
                                            account.rules.changeInterval(selected, seen);
                                            return "检查间隔已更新";
                                        },
                                        message -> {
                                            v.setEnabled(false);
                                            finished(message);
                                        });
                            });
            content.addView(scheduleOnly);
        }
        AlertDialog.Builder a =
                new AlertDialog.Builder(this)
                        .setTitle("管理规则")
                        .setView(box)
                        .setPositiveButton(
                                "预览",
                                (d, w) -> {
                                    String input = body.getText().toString(),
                                            source = url.getText().toString();
                                    long value;
                                    try {
                                        value = Long.parseLong(hours.getText().toString());
                                    } catch (Exception bad) {
                                        hint("请输入小时数");
                                        return;
                                    }
                                    hint("正在检查规则");
                                    run(
                                            () -> account.rules.preview(input, source, value),
                                            this::showPreview);
                                })
                        .setNegativeButton("取消", null);
        if (configuredRules)
            a.setNeutralButton(
                    "删除规则",
                    (d, w) ->
                            new AlertDialog.Builder(this)
                                    .setTitle("清除规则和订阅？")
                                    .setMessage("下次连接恢复全局模式。")
                                    .setNegativeButton("取消", null)
                                    .setPositiveButton(
                                            "清除",
                                            (dialog, which) ->
                                                    run(
                                                            () -> {
                                                                account.rules.forget();
                                                                return "规则已清除";
                                                            },
                                                            this::finished))
                                    .show());
        a.show();
    }

    private void showPreview(String response) {
        try {
            JSONObject data = new JSONObject(response), stats = data.getJSONObject("stats");
            boolean ready = data.getBoolean("ready");
            LinearLayout pane = column(20);
            String summary =
                    "网段 "
                            + stats.optInt("networks")
                            + " · 域名 "
                            + stats.optInt("domains")
                            + " · 例外 "
                            + stats.optInt("exceptions")
                            + "\n冲突 "
                            + stats.optInt("conflicts")
                            + " · 重复 "
                            + stats.optInt("duplicates")
                            + " · 未支持 "
                            + stats.optInt("unsupported")
                            + "\n未命中 "
                            + stats.optString("fallback");
            if (stats.has("problemLines")) summary += "\n检查行 " + stats.optString("problemLines");
            summary += ready ? "\nDNS 走 VPN。应用后使用系统网段路由。" : "\n仅预览。当前规则不会被覆盖。";
            pane.addView(text(summary, 15, INK, false));
            EditText probe = field("测试域名或 IP", false);
            pane.addView(probe);
            TextView result = text("", 14, TEAL, true);
            pane.addView(result);
            pane.addView(
                    button(
                            "测试匹配",
                            false,
                            v -> {
                                String q = probe.getText().toString();
                                run(
                                        () -> account.rules.query(q),
                                        s -> {
                                            try {
                                                JSONObject m = new JSONObject(s);
                                                result.setText(
                                                        m.getString("action")
                                                                + " · "
                                                                + (m.optInt("line") == 0
                                                                        ? "默认"
                                                                        : "第 "
                                                                                + m.optInt("line")
                                                                                + " 行"));
                                            } catch (Exception bad) {
                                                result.setText("无法匹配");
                                            }
                                        });
                            }));
            AlertDialog.Builder dialog =
                    new AlertDialog.Builder(this)
                            .setTitle("规则预览")
                            .setView(pane)
                            .setOnCancelListener(d -> account.rules.cancelPreview())
                            .setNegativeButton("取消", (d, w) -> account.rules.cancelPreview());
            if (ready)
                dialog.setPositiveButton(
                        "应用规则",
                        (d, w) ->
                                run(
                                        () -> {
                                            account.rules.apply(data.getString("token"));
                                            return "规则已应用";
                                        },
                                        this::finished));
            dialog.show();
        } catch (Exception bad) {
            hint("无法检查规则");
        }
    }

    private interface Operation {
        String execute() throws Exception;
    }

    private void run(Operation work, Consumer<String> done) {
        tasks.execute(
                () -> {
                    try {
                        String value = work.execute();
                        ui.post(
                                () -> {
                                    if (!isDestroyed()) done.accept(value);
                                });
                    } catch (Exception bad) {
                        ui.post(
                                () -> {
                                    if (!isDestroyed()) {
                                        hint("操作失败，请检查输入和网络");
                                        updateDetails();
                                    }
                                });
                    }
                });
    }

    private void finished(String msg) {
        hint(msg);
        updateDetails();
    }

    private void hint(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable shape(int color, int corners) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(corners));
        return d;
    }

    private LinearLayout column(int pad) {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        int p = dp(pad);
        v.setPadding(p, p, p, p);
        return v;
    }

    private LinearLayout card(LinearLayout parent, int color) {
        space(parent, 16);
        LinearLayout v = column(18);
        v.setBackground(shape(color, 22));
        parent.addView(v, new LinearLayout.LayoutParams(-1, -2));
        return v;
    }

    private LinearLayout row(LinearLayout parent) {
        LinearLayout v = new LinearLayout(this);
        v.setGravity(Gravity.CENTER_VERTICAL);
        parent.addView(v, new LinearLayout.LayoutParams(-1, -2));
        return v;
    }

    private LinearLayout.LayoutParams weight() {
        return new LinearLayout.LayoutParams(0, -2, 1);
    }

    private void space(LinearLayout v, int n) {
        v.addView(new View(this), new LinearLayout.LayoutParams(1, dp(n)));
    }

    private void gap(LinearLayout v) {
        v.addView(new View(this), new LinearLayout.LayoutParams(dp(10), 1));
    }

    private TextView text(String s, int size, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(s);
        v.setTextSize(size);
        v.setTextColor(color);
        v.setLineSpacing(dp(3), 1);
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        else v.setPadding(0, dp(6), 0, dp(2));
        return v;
    }

    private Button button(String name, boolean filled, View.OnClickListener action) {
        Button b = new Button(this);
        b.setText(name);
        b.setTextSize(14);
        b.setAllCaps(false);
        b.setMinimumHeight(dp(46));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(14), dp(8), dp(14), dp(8));
        b.setOnClickListener(action);
        styleButton(b, filled);
        return b;
    }

    private void styleButton(Button b, boolean active) {
        b.setBackground(shape(active ? TEAL : 0xffebf3f2, 14));
        b.setTextColor(active ? Color.WHITE : TEAL);
    }

    private EditText field(String prompt, boolean multi) {
        EditText t = new EditText(this);
        t.setHint(prompt);
        t.setSingleLine(!multi);
        t.setMaxLines(multi ? 7 : 1);
        t.setTextSize(15);
        t.setSaveEnabled(false);
        t.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        t.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return t;
    }

    private final class PowerButton extends View {
        final Paint pen = new Paint(Paint.ANTI_ALIAS_FLAG);

        PowerButton() {
            super(MainActivity.this);
            setFocusable(true);
            setClickable(true);
        }

        @Override
        protected void onDraw(Canvas c) {
            float r = getWidth() / 2f;
            pen.setStyle(Paint.Style.FILL);
            pen.setColor(0x244ee8b5);
            c.drawCircle(r, r, r * .88f, pen);
            pen.setColor(BrokerVpn.status == BrokerVpn.State.ONLINE ? 0xff60e3b2 : MINT);
            c.drawCircle(r, r, r * .73f, pen);
            pen.setColor(INK);
            pen.setStyle(Paint.Style.STROKE);
            pen.setStrokeWidth(dp(4));
            pen.setStrokeCap(Paint.Cap.ROUND);
            float d = r * .31f;
            c.drawArc(r - d, r - d, r + d, r + d, -53, 286, false, pen);
            c.drawLine(r, r - d * 1.22f, r, r - d * .08f, pen);
        }
    }
}

package io.github.bubbleofmoon.rdpbroker;

import static org.junit.Assert.*;

import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.SystemClock;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry;
import androidx.test.runner.lifecycle.Stage;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.DataInputStream;
import java.io.File;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

@RunWith(AndroidJUnit4.class)
public class VpnFlowTest {
    private void waitForDashboard(Instrumentation runner, Stage expected) {
        AtomicBoolean observed = new AtomicBoolean();
        long deadline = SystemClock.elapsedRealtime() + 10000;
        while (SystemClock.elapsedRealtime() < deadline) {
            runner.runOnMainSync(
                    () -> {
                        for (android.app.Activity view :
                                ActivityLifecycleMonitorRegistry.getInstance()
                                        .getActivitiesInStage(expected)) {
                            if (view instanceof MainActivity) observed.set(true);
                        }
                    });
            if (observed.get()) return;
            SystemClock.sleep(100);
        }
        fail(
                "dashboard never reached "
                        + expected
                        + "; foreground package "
                        + UiDevice.getInstance(runner).getCurrentPackageName()
                        + "; connection "
                        + BrokerVpn.status);
    }

    private void waitFor(BrokerVpn.State state) {
        long until = SystemClock.elapsedRealtime() + 30000;
        while (BrokerVpn.status != state && SystemClock.elapsedRealtime() < until)
            SystemClock.sleep(100);
        assertEquals(state, BrokerVpn.status);
    }

    private void transfer(String ip) throws Exception {
        InetSocketAddress destination = new InetSocketAddress(InetAddress.getByName(ip), 18899);
        byte[] msg = "dual-stack-test".getBytes(StandardCharsets.UTF_8);
        try (Socket tcp = new Socket()) {
            tcp.connect(destination, 6000);
            tcp.setSoTimeout(6000);
            tcp.getOutputStream().write(msg);
            byte[] got = new byte[msg.length];
            new DataInputStream(tcp.getInputStream()).readFully(got);
            assertArrayEquals(msg, got);
        }
        try (DatagramSocket udp = new DatagramSocket()) {
            udp.connect(destination);
            udp.setSoTimeout(6000);
            udp.send(new DatagramPacket(msg, msg.length));
            DatagramPacket response = new DatagramPacket(new byte[200], 200);
            udp.receive(response);
            assertArrayEquals(msg, Arrays.copyOf(response.getData(), response.getLength()));
        }
    }

    private UiObject2 findButton(UiDevice device, String text) {
        UiObject2 button = device.wait(Until.findObject(By.text(text)), 8000);
        assertNotNull("expected button " + text, button);
        return button;
    }

    private void importFixture(UiDevice device, String value, boolean save) {
        findButton(device, "粘贴链接").click();
        UiObject2 field = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 6000);
        assertNotNull("expected private input", field);
        field.setText(value);
        findButton(device, "预览").click();
        assertTrue(
                "expected endpoint-only preview",
                device.wait(Until.hasObject(By.textContains("10.0.2.2:26899")), 5000));
        assertFalse(
                "private link displayed in confirmation",
                device.hasObject(By.textContains("rdpbroker://")));
        findButton(device, save ? "保存" : "取消").click();
    }

    private void verifyRuleMode(ConnectivityManager cm) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 10000;
        while (SystemClock.elapsedRealtime() < deadline) {
            for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                LinkProperties props = cm.getLinkProperties(network);
                if (props == null) continue;
                boolean outbound = false, outbound6 = false, leaksIntoVpn = false;
                for (android.net.RouteInfo route : props.getRoutes()) {
                    if (route.getType() != android.net.RouteInfo.RTN_UNICAST) continue;
                    outbound |= route.matches(InetAddress.getByName("198.18.0.88"));
                    outbound6 |= route.matches(InetAddress.getByName("2001:db8:5::88"));
                    leaksIntoVpn |= route.matches(InetAddress.getByName("203.0.113.19"));
                }
                if (outbound && outbound6 && !leaksIntoVpn) return;
            }
            SystemClock.sleep(100);
        }
        fail("expected two selected prefixes and an unmatched direct address");
    }

    @Test
    public void emulatorOnlyConsentConnectStop() throws Exception {
        Instrumentation runner = InstrumentationRegistry.getInstrumentation();
        Context context = runner.getTargetContext();
        File fixture = new File(context.getFilesDir(), "emulator.link");
        assertTrue("needs a fresh disposable emulator", fixture.isFile());
        Account account = new Account(context);
        assertFalse("never replace an existing connection", account.hasLink());
        String value = new String(Files.readAllBytes(fixture.toPath()), StandardCharsets.UTF_8);
        assertTrue(fixture.delete());
        assertTrue(value.contains("@10.0.2.2:"));
        assertFalse(account.automatic());
        UiDevice device = UiDevice.getInstance(runner);
        try {
            context.startActivity(
                    new Intent(context, MainActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            importFixture(device, value, false);
            assertFalse("cancel saved a credential", account.hasLink());
            importFixture(device, value, true);
            long saveLimit = SystemClock.elapsedRealtime() + 6000;
            while (!account.hasLink() && SystemClock.elapsedRealtime() < saveLimit)
                SystemClock.sleep(80);
            assertTrue("device protected round trip", value.equals(account.read()));
            assertFalse("import must not start the VPN", BrokerVpn.status.busy);
            UiObject2 button = device.wait(Until.findObject(By.desc("连接 VPN")), 15000);
            assertNotNull("connection control not found", button);
            boolean needsGrant = VpnService.prepare(context) != null;
            button.click();
            if (needsGrant) {
                assertTrue(
                        "expected Android system VPN confirmation",
                        device.wait(Until.hasObject(By.pkg("com.android.vpndialogs")), 12000));
                UiObject2 reject =
                        device.wait(Until.findObject(By.res("android", "button2")), 4000);
                assertNotNull("expected system denial button", reject);
                reject.click();
                assertTrue(
                        "return to disconnected app",
                        device.wait(Until.hasObject(By.desc("连接 VPN")), 8000));
                assertNotNull(
                        "declined permission was treated as granted", VpnService.prepare(context));
                assertFalse(BrokerVpn.status.busy);
                device.findObject(By.desc("连接 VPN")).click();
                UiObject2 ok = device.wait(Until.findObject(By.res("android", "button1")), 6000);
                if (ok == null) ok = device.wait(Until.findObject(By.text("OK")), 2000);
                assertNotNull("expected system approval button", ok);
                ok.click();
            }
            assertEquals(
                    "notification permission fixture",
                    android.content.pm.PackageManager.PERMISSION_GRANTED,
                    context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS));
            waitFor(BrokerVpn.State.ONLINE);
            ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
            Network n = cm.getActiveNetwork();
            long deadline = SystemClock.elapsedRealtime() + 8000;
            while (SystemClock.elapsedRealtime() < deadline) {
                n = cm.getActiveNetwork();
                NetworkCapabilities caps = n == null ? null : cm.getNetworkCapabilities(n);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) break;
                SystemClock.sleep(80);
            }
            assertNotNull(n);
            assertTrue(
                    cm.getNetworkCapabilities(n).hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            LinkProperties props = cm.getLinkProperties(n);
            assertTrue(props.getDnsServers().contains(InetAddress.getByName("1.1.1.1")));
            transfer("198.18.0.88");
            transfer("2001:db8:5::88");
            waitForDashboard(runner, Stage.RESUMED);
            device.executeShellCommand(
                    "am start -W -a android.intent.action.MAIN -c android.intent.category.HOME");
            waitForDashboard(runner, Stage.STOPPED);
            transfer("198.18.0.88");
            assertEquals(
                    "VPN stopped while backgrounded", BrokerVpn.State.ONLINE, BrokerVpn.status);
            // Relaunch from the test driver, as a user tapping the icon would.
            // The background application itself may not open an activity.
            device.executeShellCommand(
                    "am start -W -a android.intent.action.MAIN "
                            + "-c android.intent.category.LAUNCHER -n "
                            + context.getPackageName()
                            + "/.MainActivity");
            waitForDashboard(runner, Stage.RESUMED);
            assertTrue(
                    "app did not become visible",
                    device.wait(Until.hasObject(By.pkg(context.getPackageName())), 10000));
            assertTrue(
                    "return to active dashboard",
                    device.wait(Until.hasObject(By.desc("断开 VPN")), 10000));
            account.automatic(true);
            BrokerVpn.request(context, BrokerVpn.STOP);
            waitFor(BrokerVpn.State.PAUSED);
            assertTrue(account.paused());
            assertFalse(account.mayRecover());
            assertEquals("已暂停", account.displayLabel(BrokerVpn.State.IDLE));
            BrokerVpn.request(context, BrokerVpn.RESUME);
            assertEquals(BrokerVpn.State.PAUSED, BrokerVpn.status);
            String plan =
                    "IP-CIDR,198.18.0.88/32,VPN\nIP-CIDR6,2001:db8:5::88/128,VPN\nFINAL,DIRECT";
            JSONObject review = new JSONObject(account.rules.preview(plan, "", 24));
            assertTrue(review.getBoolean("ready"));
            account.rules.apply(review.getString("token"));
            runner.waitForIdleSync();
            BrokerVpn.request(context, BrokerVpn.START);
            waitFor(BrokerVpn.State.ONLINE);
            assertTrue(account.mayRecover());
            verifyRuleMode(cm);
            transfer("198.18.0.88");
            transfer("2001:db8:5::88");
            BrokerVpn.request(context, BrokerVpn.STOP);
            waitFor(BrokerVpn.State.PAUSED);
        } finally {
            BrokerVpn.request(context, BrokerVpn.STOP);
            account.rules.forget();
            account.remove();
        }
    }
}

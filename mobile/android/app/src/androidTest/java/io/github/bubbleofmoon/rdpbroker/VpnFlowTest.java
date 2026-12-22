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
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;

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

@RunWith(AndroidJUnit4.class)
public class VpnFlowTest {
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
        account.save(value);
        assertTrue("device protected round trip", value.equals(account.read()));
        assertFalse(account.automatic());
        UiDevice device = UiDevice.getInstance(runner);
        try {
            context.startActivity(
                    new Intent(context, MainActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            UiObject2 button = device.wait(Until.findObject(By.desc("连接 VPN")), 15000);
            assertNotNull("connection control not found", button);
            boolean needsGrant = VpnService.prepare(context) != null;
            button.click();
            if (needsGrant) {
                assertTrue(
                        "expected Android system VPN confirmation",
                        device.wait(Until.hasObject(By.pkg("com.android.vpndialogs")), 12000));
                UiObject2 ok = device.wait(Until.findObject(By.res("android", "button1")), 6000);
                if (ok == null) ok = device.wait(Until.findObject(By.text("OK")), 2000);
                assertNotNull("expected system approval button", ok);
                ok.click();
            }
            UiObject2 notification =
                    device.wait(
                            Until.findObject(
                                    By.res(
                                            "com.android.permissioncontroller",
                                            "permission_allow_button")),
                            3500);
            if (notification != null) notification.click();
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
            device.pressHome();
            runner.waitForIdleSync();
            transfer("198.18.0.88");
            context.startActivity(
                    new Intent(context, MainActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            assertTrue(
                    "return to active dashboard",
                    device.wait(Until.hasObject(By.desc("断开 VPN")), 10000));
            account.automatic(true);
            BrokerVpn.request(context, BrokerVpn.STOP);
            waitFor(BrokerVpn.State.PAUSED);
            assertTrue(account.paused());
            assertFalse(account.mayRecover());
            runner.waitForIdleSync();
            BrokerVpn.request(context, BrokerVpn.START);
            waitFor(BrokerVpn.State.ONLINE);
            assertTrue(account.mayRecover());
            BrokerVpn.request(context, BrokerVpn.STOP);
            waitFor(BrokerVpn.State.PAUSED);
        } finally {
            BrokerVpn.request(context, BrokerVpn.STOP);
            account.remove();
        }
    }
}

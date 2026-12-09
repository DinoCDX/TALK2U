package org.example.p2ptest

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import uniffi.p2p_core.inviteQrModules

class MainActivity : ComponentActivity() {
    private lateinit var core: Core

    /** Treat the screen turning off as "locked": disappear-on-lock messages are removed. */
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) core.onScreenLock()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        core = Core(this)
        registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF))
        setContent {
            MaterialTheme {
                TestScreen(core)
            }
        }
    }

    override fun onDestroy() {
        unregisterReceiver(screenOff)
        core.close()
        super.onDestroy()
    }
}

/** Draws an invite as a QR code from the core's module grid, with a four-module quiet zone. */
@Composable
fun QrCode(text: String) {
    val qr = remember(text) { runCatching { inviteQrModules(text) }.getOrNull() }
    if (qr == null) {
        Text("Could not draw this QR code")
        return
    }
    val n = qr.size.toInt()
    Canvas(Modifier.size(260.dp).background(Color.White)) {
        val cell = size.width / (n + 8)
        for (y in 0 until n) {
            for (x in 0 until n) {
                if (qr.dark[y * n + x]) {
                    drawRect(Color.Black, Offset((x + 4) * cell, (y + 4) * cell), Size(cell, cell))
                }
            }
        }
    }
}

@Composable
fun TestScreen(core: Core) {
    var status by remember { mutableStateOf("ready") }
    var listenBind by remember { mutableStateOf("0.0.0.0:7777") }
    var myAddress by remember { mutableStateOf("") }
    var invite by remember { mutableStateOf<String?>(null) }
    var pastedInvite by remember { mutableStateOf("") }
    var relayKey by remember { mutableStateOf("") }
    var relayAddress by remember { mutableStateOf("") }
    var manualKey by remember { mutableStateOf("") }
    var manualAddress by remember { mutableStateOf("") }
    var contacts by remember { mutableStateOf(core.contacts()) }
    var selected by remember { mutableIntStateOf(0) }
    var text by remember { mutableStateOf("") }
    var disappearOnLock by remember { mutableStateOf(false) }
    var inbox by remember { mutableStateOf(listOf<String>()) }

    fun attempt(action: () -> String) {
        status = try {
            action()
        } catch (e: Exception) {
            "error: ${e.message}"
        }
    }

    fun refreshContacts() {
        contacts = core.contacts()
    }

    Column(
        modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text("My key: ${core.publicKey.hex()}")

        // 1. Listener: this device accepts connections here.
        Text("1. Listener", style = MaterialTheme.typography.titleMedium)
        OutlinedTextField(
            value = listenBind,
            onValueChange = { listenBind = it },
            label = { Text("Listen on (ip:port)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = myAddress,
            onValueChange = { myAddress = it },
            label = { Text("My reachable address (ip:port, put in invites)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = { attempt { "listening on " + core.listenOn(listenBind) } }) {
            Text("Start listener")
        }

        // 2. Invites: show a QR code, or accept someone else's invite.
        Text("2. Invites", style = MaterialTheme.typography.titleMedium)
        Button(onClick = {
            attempt {
                invite = core.createInvite(myAddress.trim())
                "invite created: scan it, or paste the text on the other device"
            }
        }) {
            Text("Create invite")
        }
        invite?.let { current ->
            QrCode(current)
            Text(current, style = MaterialTheme.typography.bodySmall)
        }
        OutlinedTextField(
            value = pastedInvite,
            onValueChange = { pastedInvite = it },
            label = { Text("Paste an invite") },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = {
            attempt {
                core.acceptInvite(pastedInvite, myAddress.trim())
                pastedInvite = ""
                refreshContacts()
                "contact added. Tap Flush, then Publish bundles, on both devices"
            }
        }) {
            Text("Accept invite")
        }

        // 3. Contacts: pick one to message. Add by hand only for LAN tests without an invite.
        Text("3. Contacts", style = MaterialTheme.typography.titleMedium)
        contacts.forEachIndexed { index, key ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = index == selected, onClick = { selected = index })
                Text("${key.hex().take(16)}…")
            }
        }
        OutlinedTextField(
            value = manualKey,
            onValueChange = { manualKey = it },
            label = { Text("Contact key (hex), by hand") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = manualAddress,
            onValueChange = { manualAddress = it },
            label = { Text("Contact address (ip:port)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = {
            attempt {
                core.addContactByHand(manualKey.unhex(), manualAddress.trim())
                refreshContacts()
                "contact added by hand"
            }
        }) {
            Text("Add by hand")
        }

        // 4. Messages.
        Text("4. Messages", style = MaterialTheme.typography.titleMedium)
        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            label = { Text("Message") },
            modifier = Modifier.fillMaxWidth(),
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = disappearOnLock, onCheckedChange = { disappearOnLock = it })
            Text("Disappear on screen lock")
        }
        Button(onClick = {
            attempt {
                val key = contacts.getOrNull(selected) ?: return@attempt "add a contact first"
                core.sendText(key, text, disappearOnLock)
                text = ""
                "queued. Tap Flush to send"
            }
        }) {
            Text("Send")
        }

        // 5. Network: flush, bundles, and the relay.
        Text("5. Network", style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                attempt {
                    val r = core.flush()
                    "delivered ${r.delivered}, relayed ${r.relayed}, retrying ${r.retrying}"
                }
            }) { Text("Flush") }
            Button(onClick = { attempt { "published bundles to ${core.publishBundles()} contact(s)" } }) {
                Text("Publish bundles")
            }
        }
        OutlinedTextField(
            value = relayKey,
            onValueChange = { relayKey = it },
            label = { Text("Relay key (hex)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = relayAddress,
            onValueChange = { relayAddress = it },
            label = { Text("Relay address (ip:port)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                attempt {
                    core.setRelay(relayKey.trim(), relayAddress.trim())
                    "relay set"
                }
            }) { Text("Use relay") }
            Button(onClick = { attempt { "relay: ${core.pollRelay()} message(s) picked up" } }) {
                Text("Poll relay")
            }
        }

        // 6. Inbox and screen lock.
        Text("6. Inbox", style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                inbox = core.recentMessages()
                status = "inbox refreshed"
            }) { Text("Refresh inbox") }
            Button(onClick = { attempt { "${core.onScreenLock()} message(s) removed by lock" } }) {
                Text("Simulate lock")
            }
        }
        inbox.forEach { Text("• $it") }

        Text("Status: $status")
    }
}

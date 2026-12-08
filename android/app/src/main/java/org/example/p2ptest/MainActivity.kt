package org.example.p2ptest

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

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

@Composable
fun TestScreen(core: Core) {
    var status by remember { mutableStateOf("ready") }
    var listen by remember { mutableStateOf("0.0.0.0:7777") }
    var contactKey by remember { mutableStateOf("") }
    var contactAddress by remember { mutableStateOf("") }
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

    val contacts = core.contacts()

    Column(
        modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text("My key: ${core.publicKey.hex()}")

        OutlinedTextField(
            value = listen,
            onValueChange = { listen = it },
            label = { Text("Listen on (ip:port)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = { attempt { "listening on " + core.startListener(listen) } }) {
            Text("Start listener")
        }

        OutlinedTextField(
            value = contactKey,
            onValueChange = { contactKey = it },
            label = { Text("Contact key (hex)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = contactAddress,
            onValueChange = { contactAddress = it },
            label = { Text("Contact address (ip:port)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = {
            attempt {
                core.addContact(contactKey.unhex(), contactAddress.trim())
                "contact added"
            }
        }) {
            Text("Add contact")
        }

        contacts.forEachIndexed { index, (key, address) ->
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                RadioButton(selected = index == selected, onClick = { selected = index })
                Text("${key.hex().take(12)}… @ $address")
            }
        }

        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            label = { Text("Message") },
            modifier = Modifier.fillMaxWidth(),
        )
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Switch(checked = disappearOnLock, onCheckedChange = { disappearOnLock = it })
            Text("Disappear on screen lock")
        }
        Button(onClick = {
            attempt {
                val (key, _) = contacts.getOrNull(selected) ?: return@attempt "pick a contact first"
                core.sendText(key, text, disappearOnLock)
                text = ""
                "queued"
            }
        }) {
            Text("Send")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                attempt {
                    val r = core.flush()
                    "delivered ${r.delivered}, relayed ${r.relayed}, retrying ${r.retrying}"
                }
            }) { Text("Flush") }
            Button(onClick = { attempt { core.publishBundles(); "bundles published" } }) {
                Text("Publish bundles")
            }
            Button(onClick = { inbox = core.recentMessages(); status = "inbox refreshed" }) {
                Text("Refresh inbox")
            }
        }

        Text("Status: $status")
        inbox.forEach { Text("• $it") }
    }
}

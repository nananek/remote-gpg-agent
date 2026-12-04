package work.chromoly.rga.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import work.chromoly.rga.Approver
import work.chromoly.rga.data.PendingRequest
import java.time.Duration
import java.time.Instant

@Composable
fun RgaApp(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    when (state.phase) {
        Approver.Phase.NeedsServer -> ServerScreen(vm, state.serverUrl)
        Approver.Phase.Locked -> LockedScreen(vm, state.serverUrl, state.busy, state.error)
        Approver.Phase.Unlocked -> RequestScreen(vm)
    }
}

@Composable
private fun Frame(title: String, content: @Composable () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp, vertical = 24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
        content()
    }
}

@Composable
private fun ServerScreen(vm: Approver, saved: String) {
    var url by remember { mutableStateOf(saved) }
    Frame("Remote GPG Agent") {
        Text(
            "rga-server の URL を入れてください（PWA と同じホスト）。",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text("https://…") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(onClick = { vm.setServerUrl(url) }, modifier = Modifier.fillMaxWidth()) {
            Text("保存")
        }
    }
}

@Composable
private fun LockedScreen(vm: Approver, serverUrl: String, busy: Boolean, error: String?) {
    Frame("解錠") {
        Text(serverUrl, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        Text(
            "パスキーで envelope を開きます。秘密鍵はこの端末のメモリ上だけに置かれます。",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(
            onClick = { vm.unlock() },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            if (busy) CircularProgressIndicator(modifier = Modifier.height(18.dp)) else Text("パスキーで解錠")
        }
        if (error != null) {
            Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = { vm.dismissError() }) { Text("閉じる") }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RequestScreen(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    val now = rememberClockTick()
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("承認待ち") },
                actions = {
                    TextButton(onClick = { vm.lock() }) { Text("ロック") }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
    ) { pad ->
        Column(modifier = Modifier.padding(pad).fillMaxSize()) {
            if (state.error != null) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        state.error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { vm.dismissError() }) { Text("閉じる") }
                }
            }
            if (state.requests.isEmpty()) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text("承認待ちはありません", style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "解錠中: ${state.keys.size} 鍵",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    items(state.requests, key = { it.id }) { req ->
                        RequestCard(vm, req, state.busy, now)
                    }
                }
            }
        }
    }
}

@Composable
private fun RequestCard(vm: Approver, req: PendingRequest, busy: Boolean, now: Instant) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(req.purpose.ifEmpty { "署名要求" }, style = MaterialTheme.typography.titleMedium)
            if (req.description.isNotEmpty()) {
                Text(req.description, style = MaterialTheme.typography.bodyMedium)
            }
            Text(
                "要求元: ${req.clientName.ifEmpty { "不明" }} / ${sizeLabel(req.dataSize)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "鍵: ${req.keyFingerprint.takeLast(8)}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (req.mode != "digest") {
                Text(
                    "data モードの要求です。このアプリは未対応なので拒否してください。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            } else if (!req.dataAvailable) {
                Text(
                    "大きいデータのため、内容は端末に届いていません（digest のみ）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                "残り ${remaining(req.expiresAt, now)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { vm.approve(req) },
                    enabled = !busy && req.mode == "digest",
                    modifier = Modifier.weight(1f),
                ) { Text("承認") }
                OutlinedButton(
                    onClick = { vm.deny(req) },
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                ) { Text("拒否") }
            }
        }
    }
}

@Composable
private fun rememberClockTick(): Instant {
    var now by remember { mutableStateOf(Instant.now()) }
    LaunchedEffect(Unit) {
        while (true) {
            now = Instant.now()
            kotlinx.coroutines.delay(1000)
        }
    }
    return now
}

private fun remaining(expiresAt: String, now: Instant): String = runCatching {
    val left = Duration.between(now, Instant.parse(expiresAt))
    if (left.isNegative) "0:00" else "%d:%02d".format(left.seconds / 60, left.seconds % 60)
}.getOrDefault("—")

private fun sizeLabel(bytes: Int): String = when {
    bytes >= 1 shl 20 -> "%.1f MiB".format(bytes / 1048576.0)
    bytes >= 1 shl 10 -> "%.0f KiB".format(bytes / 1024.0)
    else -> "$bytes B"
}

package work.chromoly.rga.desktop

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import work.chromoly.rga.crypto.B64
import work.chromoly.rga.data.PendingRequest
import work.chromoly.rga.sanitizePreview
import java.time.Duration
import java.time.Instant

private val PagePadding = Modifier.padding(start = 20.dp, end = 20.dp, top = 24.dp, bottom = 40.dp)

@Composable
fun DesktopApp(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    Surface(color = Pwa.Bg, modifier = Modifier.fillMaxSize()) {
        Box(Modifier.fillMaxSize()) {
            when (state.phase) {
                DesktopApprover.Phase.NeedsServer -> ServerScreen(vm)
                DesktopApprover.Phase.NeedsEnrollment -> EnrollmentScreen(vm)
                DesktopApprover.Phase.Locked -> LockedScreen(vm)
                DesktopApprover.Phase.Unlocked -> when (state.screen) {
                    DesktopApprover.Screen.Requests -> RequestsScreen(vm)
                    DesktopApprover.Screen.Detail -> RequestDetailScreen(vm)
                    DesktopApprover.Screen.Keys -> KeysScreen(vm)
                    DesktopApprover.Screen.Settings -> SettingsScreen(vm)
                }
            }
        }
    }
}

/* --- 部品 --------------------------------------------------------------- */

@Composable
private fun Card(content: @Composable () -> Unit) {
    Surface(
        color = Pwa.Surface,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, Pwa.Line),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(20.dp)) { content() }
    }
}

@Composable
private fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    Surface(
        color = if (enabled) Pwa.Accent else Pwa.Line,
        contentColor = if (enabled) Color.White else Pwa.Muted,
        shape = RoundedCornerShape(10.dp),
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 46.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 11.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text, fontSize = 16.sp, fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun PlainButton(
    text: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    danger: Boolean = false,
    modifier: Modifier = Modifier,
) {
    Surface(
        color = Pwa.Surface,
        contentColor = when {
            !enabled -> Pwa.Muted
            danger -> Pwa.Danger
            else -> Pwa.Text
        },
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, Pwa.Line),
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 46.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 11.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text, fontSize = 16.sp, fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun QuietButton(text: String, onClick: () -> Unit) {
    Surface(color = Color.Transparent, onClick = onClick) {
        Text(
            text,
            color = Pwa.Muted,
            fontSize = 15.sp,
            modifier = Modifier.padding(vertical = 9.dp, horizontal = 6.dp),
        )
    }
}

@Composable
private fun TextField(value: String, onValueChange: (String) -> Unit, placeholder: String) {
    Surface(
        color = Pwa.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, Pwa.Line),
        modifier = Modifier.fillMaxWidth(),
    ) {
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            textStyle = LocalTextStyle.current.copy(fontSize = 16.sp, color = Pwa.Text),
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
            decorationBox = { inner ->
                if (value.isEmpty()) {
                    Text(placeholder, fontSize = 16.sp, color = Pwa.Muted)
                }
                inner()
            },
        )
    }
}

@Composable
private fun Muted(text: String, mono: Boolean = false) {
    Text(
        text,
        color = Pwa.Muted,
        fontSize = 14.sp,
        lineHeight = 21.sp,
        fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
    )
}

@Composable
private fun Warn(text: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(Pwa.WarnBg)
            .drawBehind {
                drawRect(
                    Pwa.WarnLine,
                    size = Size(3.dp.toPx(), size.height),
                )
            }
            .padding(start = 15.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
    ) {
        Text(text, color = Pwa.WarnText, fontSize = 14.sp, lineHeight = 21.sp)
    }
}

@Composable
private fun ErrorLine(text: String, onDismiss: () -> Unit) {
    Column {
        Text(text, color = Pwa.Danger, fontSize = 14.sp, lineHeight = 21.sp)
        QuietButton("閉じる", onDismiss)
    }
}

@Composable
private fun NoticeLine(text: String, onDismiss: () -> Unit) {
    Column {
        Text(text, color = Pwa.Ok, fontSize = 14.sp, lineHeight = 21.sp)
        QuietButton("閉じる", onDismiss)
    }
}

@Composable
private fun StateMessages(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    if (state.notice != null) {
        Spacer(Modifier.height(12.dp))
        NoticeLine(state.notice!!) { vm.dismissError() }
    }
    if (state.error != null) {
        Spacer(Modifier.height(12.dp))
        ErrorLine(state.error!!) { vm.dismissError() }
    }
}

/* --- 画面 --------------------------------------------------------------- */

@Composable
private fun ServerScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    var url by remember(state.serverUrl) { mutableStateOf(state.serverUrl) }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Text("Remote GPG Agent", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(8.dp))
        Muted("rga-server の URL（PWA と同じホスト）。")
        Spacer(Modifier.height(16.dp))
        Card {
            Text("サーバ", fontSize = 15.sp, color = Pwa.Text)
            Spacer(Modifier.height(8.dp))
            TextField(url, { url = it }, "https://…")
            Spacer(Modifier.height(16.dp))
            PrimaryButton("保存", { vm.setServerUrl(url) })
            if (state.serverUrl.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                PlainButton("戻る", { vm.cancelEdit() })
            }
        }
        StateMessages(vm)
    }
}

@Composable
private fun EnrollmentScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    val scope = rememberCoroutineScope()
    var code by remember { mutableStateOf("") }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Text("端末を登録", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(8.dp))
        Muted(state.serverUrl, mono = true)
        Spacer(Modifier.height(16.dp))
        Card {
            Text(
                "ブラウザで PWA を開き、パスキーで解錠して、この端末に鍵を渡します。" +
                    "解錠は OS の Secret Service（login keyring）のロック解除に委譲しており、" +
                    "このアプリ独自のパスフレーズや生体認証は使いません。",
                fontSize = 16.sp,
                lineHeight = 24.sp,
                color = Pwa.Text,
            )
            Spacer(Modifier.height(16.dp))
            PrimaryButton(
                "ブラウザで PWA を開いて登録",
                { vm.beginEnrollment() },
                enabled = !state.busy,
            )
            if (state.enrollmentUrl != null) {
                Spacer(Modifier.height(12.dp))
                Muted("次の URL をブラウザで開きました。開かない場合はコピーして開いてください。")
                Spacer(Modifier.height(4.dp))
                Muted(state.enrollmentUrl!!, mono = true)
                Spacer(Modifier.height(12.dp))
                Text(
                    "PWA に表示される戻りコード（deviceId.fetchToken）を貼り付けてください。",
                    fontSize = 15.sp,
                    color = Pwa.Text,
                )
                Spacer(Modifier.height(8.dp))
                TextField(code, { code = it }, "deviceId.fetchToken")
                Spacer(Modifier.height(12.dp))
                if (state.busy) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                        CircularProgressIndicator(color = Pwa.Accent)
                    }
                } else {
                    PrimaryButton(
                        "登録を完了",
                        { scope.launch { vm.submitReturnCode(code) } },
                        enabled = code.isNotBlank(),
                    )
                }
            } else if (state.busy) {
                Spacer(Modifier.height(12.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                    CircularProgressIndicator(color = Pwa.Accent)
                }
            }
            Spacer(Modifier.height(10.dp))
            PlainButton("サーバ URL を変更", { vm.editServer() })
        }
        StateMessages(vm)
    }
}

@Composable
private fun LockedScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Text("解錠", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(8.dp))
        Muted(state.serverUrl, mono = true)
        Spacer(Modifier.height(16.dp))
        Card {
            Text(
                "Secret Service（OS の login keyring）から保存済みの端末鍵を読み込みます。" +
                    "解錠は OS の login keyring のロック解除に委譲しており、" +
                    "このアプリ独自のパスフレーズや生体認証は使いません。" +
                    "キーチェーンがロックされている場合はエラーがそのまま表示されます。",
                fontSize = 16.sp,
                lineHeight = 24.sp,
                color = Pwa.Text,
            )
            Spacer(Modifier.height(16.dp))
            if (state.busy) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                    CircularProgressIndicator(color = Pwa.Accent)
                }
            } else {
                PrimaryButton("Secret Service から読み込む", { vm.unlock() })
            }
            Spacer(Modifier.height(10.dp))
            PlainButton("サーバ URL を変更", { vm.editServer() })
        }
        StateMessages(vm)
    }
}

@Composable
private fun RequestsScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    val now = rememberClockTick()
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    if (state.requests.isEmpty()) "承認待ち" else "承認待ち ${state.requests.size} 件",
                    fontSize = 24.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = Pwa.Text,
                )
                Muted("登録済み: ${state.keyCount} 鍵")
            }
            QuietButton("鍵") { vm.openKeys() }
            QuietButton("設定") { vm.openSettings() }
            QuietButton("ロック") { vm.lock() }
        }
        Spacer(Modifier.height(12.dp))
        if (state.notice != null) {
            NoticeLine(state.notice!!) { vm.dismissError() }
            Spacer(Modifier.height(10.dp))
        }
        if (state.error != null) {
            ErrorLine(state.error!!) { vm.dismissError() }
            Spacer(Modifier.height(10.dp))
        }
        if (state.loading && state.requests.isEmpty()) {
            Card {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp, color = Pwa.Accent)
                    Spacer(Modifier.width(12.dp))
                    Text("署名待ちを読み込み中...", fontSize = 15.sp, color = Pwa.Text)
                }
            }
            return@Column
        }
        if (state.requests.isEmpty()) {
            Card {
                Text("承認待ちはありません", fontSize = 16.sp, color = Pwa.Text)
                Spacer(Modifier.height(4.dp))
                Muted("端末で git commit -S すると、ここに要求が出ます（3 秒ごとに更新）。")
            }
            return@Column
        }
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (state.loading) {
                Card {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = Pwa.Accent,
                        )
                        Spacer(Modifier.width(10.dp))
                        Muted("更新中...")
                    }
                }
            }
            state.requests.forEach { req ->
                RequestSummaryCard(vm, req, now)
            }
        }
    }
}

@Composable
private fun RequestSummaryCard(vm: DesktopApprover, req: PendingRequest, now: Instant) {
    Surface(
        color = Pwa.Surface,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, Pwa.Line),
        onClick = { vm.openDetail(req.id) },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Column(Modifier.weight(1f)) {
                    Text(
                        sanitizePreview(req.purpose.ifEmpty { "署名要求" }),
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                        lineHeight = 25.sp,
                        color = Pwa.Text,
                    )
                    Spacer(Modifier.height(4.dp))
                    Muted("${sanitizePreview(req.clientName.ifEmpty { "不明" })} / ${sizeLabel(req.dataSize)}")
                    Muted("鍵 ${req.keyFingerprint.takeLast(16).ifEmpty { "不明" }}", mono = true)
                    if (req.mode != "digest") {
                        Spacer(Modifier.height(6.dp))
                        Text("data モード（未対応）", color = Pwa.Danger, fontSize = 14.sp)
                    }
                }
                Spacer(Modifier.width(12.dp))
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    val left = remainingSeconds(req.expiresAt, now)
                    Text(
                        timeLeft(left),
                        fontSize = 15.sp,
                        fontWeight = if (left <= 0) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (left <= 0) Pwa.Danger else Pwa.Text,
                        style = TextStyle(fontFeatureSettings = "tnum"),
                        textAlign = TextAlign.Center,
                    )
                    Muted("残り")
                }
            }
            if (req.description.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    sanitizePreview(req.description),
                    fontSize = 15.sp,
                    lineHeight = 22.sp,
                    color = Pwa.Text,
                )
            }
        }
    }
}

@Composable
private fun RequestDetailScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    val req = state.requests.firstOrNull { it.id == state.selectedRequestId }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            QuietButton("← 一覧へ") { vm.openRequests() }
            Spacer(Modifier.weight(1f))
            Muted("要求の詳細")
        }
        Spacer(Modifier.height(8.dp))
        if (req == null) {
            Card {
                Text("この要求は処理済みか期限切れです。", fontSize = 16.sp, color = Pwa.Text)
            }
            StateMessages(vm)
            return@Column
        }
        val now = rememberClockTick()
        Card {
            Text(
                sanitizePreview(req.purpose.ifEmpty { "署名要求" }),
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = Pwa.Text,
            )
            Spacer(Modifier.height(4.dp))
            Muted("${sanitizePreview(req.clientName.ifEmpty { "不明" })} / ${sizeLabel(req.dataSize)}")
            Muted("鍵 ${req.keyFingerprint.ifEmpty { "不明" }}", mono = true)
            val origin = listOfNotNull(
                req.clientProcess.takeIf { it.isNotEmpty() }?.let { "プロセス ${sanitizePreview(it)}" },
                req.clientUser.takeIf { it.isNotEmpty() }?.let { "ユーザー ${sanitizePreview(it)}" },
            ).joinToString(" · ")
            if (origin.isNotEmpty()) Muted("$origin（申告）")
            if (req.clientArgv.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    sanitizePreview(req.clientArgv),
                    color = Pwa.Muted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.height(8.dp))
            val left = remainingSeconds(req.expiresAt, now)
            Muted("残り ${timeLeft(left)}（期限 ${req.expiresAt.ifEmpty { "不明" }}）")
            if (req.description.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    sanitizePreview(req.description),
                    fontSize = 16.sp,
                    lineHeight = 24.sp,
                    color = Pwa.Text,
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        if (req.mode != "digest") {
            Warn("data モードの要求です。この Linux アプリは未対応なので拒否してください。")
            Spacer(Modifier.height(12.dp))
        } else if (req.dataSize > DesktopApprover.SMALL_DATA_LIMIT) {
            Warn("1 MiB を超えるデータのため、内容は検証できません（content cannot be verified）。")
            Spacer(Modifier.height(12.dp))
        } else if (!req.dataAvailable) {
            Warn("データ本体が届いていないため、内容は検証できません（content cannot be verified）。")
            Spacer(Modifier.height(12.dp))
        }
        Card {
            if (req.preview.isNotEmpty()) {
                Muted(sanitizePreview(req.preview))
                Spacer(Modifier.height(8.dp))
            }
            if (req.dataSha256.isNotEmpty()) {
                Muted("data SHA-256: ${req.dataSha256}", mono = true)
                Spacer(Modifier.height(4.dp))
            }
            val digestHex = remember(req.id, req.digestB64) {
                runCatching {
                    B64.decode(req.digestB64).take(16).joinToString(" ") { "%02x".format(it) }
                }.getOrDefault("")
            }
            if (digestHex.isNotEmpty()) {
                Muted("digest 先頭: $digestHex …", mono = true)
                Spacer(Modifier.height(8.dp))
            }
            PreviewBlock(req)
            if (req.dataPreviewB64.isEmpty()) {
                Muted("プレビューはありません。")
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            PrimaryButton(
                if (state.signingId == req.id) "署名しています..." else "承認",
                { vm.approve(req) },
                enabled = state.signingId == null && req.mode == "digest",
                modifier = Modifier.weight(1f),
            )
            PlainButton(
                "拒否",
                { vm.deny(req) },
                enabled = state.signingId == null,
                danger = true,
                modifier = Modifier.weight(1f),
            )
        }
        StateMessages(vm)
    }
}

@Composable
private fun PreviewBlock(req: PendingRequest) {
    val bytes = remember(req.id, req.dataPreviewB64) {
        if (req.dataPreviewB64.isEmpty()) null else runCatching {
            java.util.Base64.getDecoder().decode(req.dataPreviewB64)
        }.getOrNull()
    }
    val binary = bytes != null && looksBinary(bytes)
    val body = if (bytes == null || binary) "" else sanitizePreview(
        String(bytes, 0, minOf(bytes.size, 4096), Charsets.UTF_8),
    )
    var expanded by remember(req.id) { mutableStateOf(false) }
    when {
        binary -> {
            Spacer(Modifier.height(8.dp))
            Muted("${sizeLabel(req.dataSize)} のバイナリです。中身は表示しません。")
        }
        body.isNotEmpty() -> {
            Surface(
                color = Pwa.Bg,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, Pwa.Line),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    body,
                    color = Pwa.Text,
                    fontSize = 12.sp,
                    lineHeight = 19.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = if (expanded) 60 else 8,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(12.dp),
                )
            }
            if (body.count { it == '\n' } + 1 > 8 || req.dataSize > 4096) {
                QuietButton(if (expanded) "閉じる" else "もっと見る") { expanded = !expanded }
            }
            if (req.dataSize > 4096) {
                Muted("… 先頭 4KB のみ（全文は PWA で確認できます / ${sizeLabel(req.dataSize)}）")
            }
        }
    }
}

@Composable
private fun KeysScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            QuietButton("← 一覧へ") { vm.openRequests() }
            Spacer(Modifier.weight(1f))
            Muted("鍵 ${state.keys.size} 個")
        }
        Spacer(Modifier.height(8.dp))
        Text("鍵", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(12.dp))
        if (state.keys.isEmpty()) {
            Card { Muted("鍵がありません。") }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                state.keys.forEach { key ->
                    Card {
                        Text(key.label.ifEmpty { "（ラベルなし）" }, fontSize = 16.sp, fontWeight = FontWeight.Medium, color = Pwa.Text)
                        Spacer(Modifier.height(4.dp))
                        Muted("uid: ${key.userId}")
                        Spacer(Modifier.height(4.dp))
                        Muted("fingerprint: ${key.fingerprint}", mono = true)
                        Spacer(Modifier.height(12.dp))
                        PlainButton(
                            "公開鍵をコピー",
                            {
                                val ok = copyToClipboard(key.publicKeyArmored)
                                if (ok) vm.showNotice("公開鍵をコピーしました")
                                else vm.showNotice("公開鍵をクリップボードへコピーできませんでした")
                            },
                            enabled = key.publicKeyArmored.isNotEmpty(),
                        )
                    }
                }
            }
        }
        StateMessages(vm)
    }
}

@Composable
private fun SettingsScreen(vm: DesktopApprover) {
    val state by vm.state.collectAsState()
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            QuietButton("← 一覧へ") { vm.openRequests() }
            Spacer(Modifier.weight(1f))
            Muted("設定")
        }
        Spacer(Modifier.height(8.dp))
        Text("設定", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(12.dp))
        Card {
            Text("サーバ URL", fontSize = 16.sp, fontWeight = FontWeight.Medium, color = Pwa.Text)
            Spacer(Modifier.height(4.dp))
            Muted(state.serverUrl, mono = true)
            Spacer(Modifier.height(12.dp))
            PlainButton("サーバ URL を変更", { vm.editServer() })
        }
        Spacer(Modifier.height(12.dp))
        Card {
            Text("端末の登録", fontSize = 16.sp, fontWeight = FontWeight.Medium, color = Pwa.Text)
            Spacer(Modifier.height(4.dp))
            Muted("保存先: Secret Service（work.chromoly.rga / device-store/v1）")
            Spacer(Modifier.height(4.dp))
            Muted(
                "解錠は OS の Secret Service（login keyring）のロック解除に委譲しています。" +
                    "この Linux アプリに生体認証や独自のパスフレーズはありません。",
            )
            Spacer(Modifier.height(12.dp))
            PlainButton(
                "登録を取り消して削除",
                { vm.deleteEnrollment() },
                enabled = !state.busy,
                danger = true,
            )
        }
        StateMessages(vm)
    }
}

/* --- 小物 --------------------------------------------------------------- */

private fun copyToClipboard(text: String): Boolean {
    if (text.isEmpty()) return false
    return runCatching {
        val selection = java.awt.datatransfer.StringSelection(text)
        java.awt.Toolkit.getDefaultToolkit().systemClipboard.setContents(selection, null)
    }.isSuccess
}

/** 文字として見せると化ける中身か（PWA / Android の looksBinary と同じ規則）。 */
private fun looksBinary(b: ByteArray): Boolean {
    if (b.isEmpty()) return false
    var control = 0
    for (x in b) {
        val v = x.toInt() and 0xff
        if (v == 0) return true
        if (v < 0x09 || (v > 0x0d && v < 0x20) || v == 0x7f) control++
    }
    return control.toDouble() / b.size > 0.05
}

@Composable
private fun rememberClockTick(): Instant {
    var now by remember { mutableStateOf(Instant.now()) }
    LaunchedEffect(Unit) {
        while (true) {
            now = Instant.now()
            delay(1000)
        }
    }
    return now
}

private fun remainingSeconds(expiresAt: String, now: Instant): Long = runCatching {
    Duration.between(now, Instant.parse(expiresAt)).seconds
}.getOrDefault(0)

private fun timeLeft(seconds: Long): String =
    if (seconds <= 0) "0:00" else "%d:%02d".format(seconds / 60, seconds % 60)

private fun sizeLabel(bytes: Int): String = when {
    bytes >= 1 shl 20 -> "%.1f MiB".format(bytes / 1048576.0)
    bytes >= 1 shl 10 -> "%.0f KiB".format(bytes / 1024.0)
    else -> "$bytes B"
}

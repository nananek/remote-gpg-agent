package work.chromoly.rga.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import work.chromoly.rga.Approver
import work.chromoly.rga.data.PendingRequest
import work.chromoly.rga.data.StoredTokenKey
import work.chromoly.rga.sanitizePreview
import java.time.Duration
import java.time.Instant

private val PagePadding = Modifier.padding(start = 20.dp, end = 20.dp, top = 28.dp, bottom = 72.dp)

@Composable
fun RgaApp(vm: Approver, onEnroll: () -> Unit) {
    val state by vm.state.collectAsStateWithLifecycle()
    Surface(color = Pwa.Bg, modifier = Modifier.fillMaxSize()) {
        // 端末のステータスバー・ジェスチャーバーに内容を食わせない。
        Box(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
            when (state.phase) {
                Approver.Phase.NeedsServer -> ServerScreen(vm)
                Approver.Phase.NeedsEnrollment -> EnrollmentScreen(vm, onEnroll)
                Approver.Phase.Locked -> LockedScreen(vm)
                Approver.Phase.Unlocked -> when {
                    state.settingsOpen -> NotificationScreen(vm)
                    state.keysOpen -> KeysScreen(vm)
                    else -> RequestScreen(vm)
                }
            }
        }
    }
}

/* --- PWA の部品 --------------------------------------------------------- */

/** .card: 白地 + 1px の罫 + 12px 角 + 20px の内側。 */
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
private fun PrimaryButton(text: String, onClick: () -> Unit, enabled: Boolean = true, modifier: Modifier = Modifier) {
    Surface(
        color = if (enabled) Pwa.Accent else Pwa.Line,
        contentColor = if (enabled) Color.White else Pwa.Muted,
        shape = RoundedCornerShape(10.dp),
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 48.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text, fontSize = 17.sp, fontWeight = FontWeight.Medium)
        }
    }
}

/** button（既定）: 白地 + 罫線。 */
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
        modifier = modifier.heightIn(min = 48.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text, fontSize = 17.sp, fontWeight = FontWeight.Medium)
        }
    }
}

/** 文字だけのボタン（PWA には無いが、URL 変更のような控えめな導線に使う）。 */
@Composable
private fun QuietButton(text: String, onClick: () -> Unit) {
    Surface(color = Color.Transparent, onClick = onClick) {
        Text(
            text,
            color = Pwa.Muted,
            fontSize = 15.sp,
            modifier = Modifier.padding(vertical = 10.dp, horizontal = 2.dp),
        )
    }
}

/** input: 白地 + 罫 + 10px 角 + 12/14 の内側。 */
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
            textStyle = LocalTextStyle.current.copy(fontSize = 17.sp, color = Pwa.Text),
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
            decorationBox = { inner ->
                if (value.isEmpty()) {
                    Text(placeholder, fontSize = 17.sp, color = Pwa.Muted)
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
        fontSize = 15.sp,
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
                drawRect(Pwa.WarnLine, size = androidx.compose.ui.geometry.Size(3.dp.toPx(), size.height))
            }
            .padding(start = 15.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
    ) {
        Text(text, color = Pwa.WarnText, fontSize = 15.sp, lineHeight = 23.sp)
    }
}

@Composable
private fun ErrorLine(text: String, onDismiss: () -> Unit) {
    Column {
        Text(text, color = Pwa.Danger, fontSize = 15.sp)
        QuietButton("閉じる", onDismiss)
    }
}

/* --- 画面 --------------------------------------------------------------- */

@Composable
private fun ServerScreen(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    var url by remember { mutableStateOf(state.serverUrl) }
    Column(modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding)) {
        Text("Remote GPG Agent", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(8.dp))
        Muted("rga-server の URL（PWA と同じホスト）。")
        Spacer(Modifier.height(16.dp))
        Card {
            Text("サーバ", fontSize = 15.sp, color = Pwa.Text)
            Spacer(Modifier.height(8.dp))
            TextField(url, { url = it }, "https://…")
            Spacer(Modifier.height(18.dp))
            PrimaryButton("保存", { vm.setServerUrl(url) })
            if (state.serverUrl.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                PlainButton("戻る", { vm.cancelEdit() })
            }
        }
        if (state.error != null) {
            Spacer(Modifier.height(16.dp))
            ErrorLine(state.error!!) { vm.dismissError() }
        }
    }
}

@Composable
private fun EnrollmentScreen(vm: Approver, onEnroll: () -> Unit) {
    val state by vm.state.collectAsStateWithLifecycle()
    Column(modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding)) {
        Text("端末を登録", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(8.dp))
        Muted(state.serverUrl, mono = true)
        Spacer(Modifier.height(16.dp))
        Card {
            Text(
                "ブラウザで PWA を開き、パスキーで解錠して、この端末に鍵を渡します。鍵はこの端末の Keystore に包んで保存され、以後は生体認証だけで解錠できます。",
                fontSize = 17.sp,
                lineHeight = 26.sp,
                color = Pwa.Text,
            )
            Spacer(Modifier.height(18.dp))
            if (state.busy) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                    CircularProgressIndicator(color = Pwa.Accent)
                }
            } else {
                PrimaryButton("ブラウザで解錠して登録", onEnroll)
            }
            Spacer(Modifier.height(12.dp))
            PlainButton("サーバ URL を変更", { vm.editServer() })
            if (state.notice != null) {
                Spacer(Modifier.height(16.dp))
                Text(state.notice!!, color = Pwa.Text, fontSize = 15.sp)
            }
            if (state.error != null) {
                Spacer(Modifier.height(16.dp))
                ErrorLine(state.error!!) { vm.dismissError() }
            }
        }
    }
}

@Composable
private fun LockedScreen(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    Column(modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding)) {
        Text("解錠", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
        Spacer(Modifier.height(8.dp))
        Muted(state.serverUrl, mono = true)
        Spacer(Modifier.height(16.dp))
        Card {
            Text(
                "生体認証で Keystore の鍵を開き、署名鍵をメモリに載せます。生体認証が通らなければ鍵は開きません。",
                fontSize = 17.sp,
                lineHeight = 26.sp,
                color = Pwa.Text,
            )
            Spacer(Modifier.height(18.dp))
            PrimaryButton("生体認証で解錠", { vm.requestUnlock() })
            Spacer(Modifier.height(12.dp))
            PlainButton("サーバ URL を変更", { vm.editServer() })
            if (state.notice != null) {
                Spacer(Modifier.height(16.dp))
                Text(state.notice!!, color = Pwa.Text, fontSize = 15.sp)
            }
            if (state.error != null) {
                Spacer(Modifier.height(16.dp))
                ErrorLine(state.error!!) { vm.dismissError() }
            }
        }
    }
}

@Composable
private fun KeysScreen(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("鍵", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
                Muted("vault 鍵 ${state.keyCount} 個")
            }
            QuietButton("戻る") { vm.closeKeys() }
        }
        if (state.error != null) {
            ErrorLine(state.error!!) { vm.dismissError() }
        }
        if (state.notice != null) {
            Muted(state.notice!!)
        }
        Card {
            Text(
                "セキュリティキー（OpenPGP カード）",
                fontSize = 19.sp,
                fontWeight = FontWeight.SemiBold,
                color = Pwa.Text,
            )
            Spacer(Modifier.height(6.dp))
            Muted("OpenKeychain（nananek フォーク）で、カード内の鍵を token 鍵としてサーバに登録します。秘密鍵は端末に保存されません。")
            Spacer(Modifier.height(14.dp))
            if (state.tokenKeys.isEmpty()) {
                Muted("まだ登録されていません。")
            } else {
                state.tokenKeys.forEachIndexed { index, key ->
                    if (index > 0) Spacer(Modifier.height(12.dp))
                    Text(
                        sanitizePreview(key.label.ifEmpty { "セキュリティキー" }),
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Medium,
                        color = Pwa.Text,
                    )
                    Muted("fingerprint 下 16 桁: ${key.fingerprint.takeLast(16).uppercase()}", mono = true)
                }
            }
            Spacer(Modifier.height(16.dp))
            PrimaryButton(
                if (state.tokenRegisterRequested) "OpenKeychain を開いています…" else "セキュリティキーを追加",
                { vm.requestTokenRegistration() },
                enabled = !state.tokenRegisterRequested && !state.busy && state.signingId == null,
            )
        }
    }
}

@Composable
private fun NotificationScreen(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    val push = state.push
    val context = androidx.compose.ui.platform.LocalContext.current
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).then(PagePadding),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("通知", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = Pwa.Text)
                Muted("署名要求が来たときに知らせます。")
            }
            QuietButton("戻る") { vm.closeSettings() }
        }
        Card {
            Text("端末の許可", fontSize = 17.sp, color = Pwa.Text)
            Spacer(Modifier.height(4.dp))
            Muted(if (push.permissionGranted) "有効" else "無効（通知は表示されません）")
            Spacer(Modifier.height(12.dp))
            PlainButton(
                text = if (push.permissionGranted) "通知の設定を開く" else "通知を許可する",
                onClick = {
                    val intent = android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, context.packageName)
                        .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                    runCatching { context.startActivity(intent) }
                    Unit
                },
            )
        }
        Card {
            Text("サーバへの登録", fontSize = 17.sp, color = Pwa.Text)
            Spacer(Modifier.height(4.dp))
            Muted(
                when {
                    push.registered -> "登録済み（${push.token?.takeLast(6) ?: "?"}）"
                    push.error != null -> push.error!!
                    else -> "確認中…"
                },
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                PlainButton(text = "再登録", onClick = { vm.refreshPush() })
                PrimaryButton("テスト通知", { vm.sendSelfTest() }, enabled = !state.busy, modifier = Modifier.weight(1f))
            }
            if (state.notice != null) {
                Spacer(Modifier.height(8.dp))
                Muted(state.notice!!)
            }
            if (state.error != null) {
                Spacer(Modifier.height(8.dp))
                Muted(state.error!!)
            }
        }
        Card {
            Text("仕組み", fontSize = 17.sp, color = Pwa.Text)
            Spacer(Modifier.height(4.dp))
            Muted("通知に載せるのは目的とクライアント名だけです。digest や本文は送りません。Play services が無い端末では、アプリを開いている間の取得だけになります。")
        }
    }
}

@Composable
private fun RequestScreen(vm: Approver) {
    val state by vm.state.collectAsStateWithLifecycle()
    val now = rememberClockTick()
    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 28.dp, bottom = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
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
            QuietButton("通知") { vm.openSettings() }
            QuietButton("ロック") { vm.lock() }
        }
        if (state.error != null) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp)) {
                ErrorLine(state.error!!) { vm.dismissError() }
                Spacer(Modifier.height(12.dp))
            }
        }
        when {
            state.loading && state.requests.isEmpty() -> {
                Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp)) {
                    LoadingRequests(0)
                }
            }
            state.requests.isEmpty() -> {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp),
                ) {
                    Card {
                        Text("承認待ちはありません", fontSize = 17.sp, color = Pwa.Text)
                        Spacer(Modifier.height(4.dp))
                        Muted("端末で git commit -S すると、ここに要求が出ます。")
                    }
                }
            }
            else -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 20.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(bottom = 72.dp),
                ) {
                    if (state.loading) {
                        item(key = "loading") { LoadingRequests(state.requests.size) }
                    }
                    items(state.requests, key = { it.id }) { req ->
                        val tokenKey = remember(req.keyFingerprint, state.tokenKeys) {
                            state.tokenKeys.firstOrNull {
                                it.fingerprint.equals(req.keyFingerprint, ignoreCase = true)
                            }
                        }
                        RequestCard(
                            vm,
                            req,
                            tokenKey = tokenKey,
                            signing = state.signingId == req.id,
                            busy = state.busy || state.signPending != null || state.signingId != null ||
                                state.tokenSignPending != null,
                            now = now,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LoadingRequests(count: Int) {
    Card {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(
                modifier = Modifier.size(20.dp),
                strokeWidth = 2.dp,
                color = Pwa.Accent,
            )
            Spacer(Modifier.width(12.dp))
            Text(
                when (count) {
                    0 -> "署名待ちを読み込み中..."
                    1 -> "1件の署名待ちを読み込み中..."
                    else -> "${count}件の署名待ちを読み込み中..."
                },
                fontSize = 16.sp,
                color = Pwa.Text,
            )
        }
    }
}

@Composable
private fun RequestCard(
    vm: Approver,
    req: PendingRequest,
    tokenKey: StoredTokenKey?,
    signing: Boolean,
    busy: Boolean,
    now: Instant,
) {
    val previewSize = remember(req.dataPreviewB64) {
        if (req.dataPreviewB64.isEmpty()) 0 else runCatching {
            android.util.Base64.decode(req.dataPreviewB64, android.util.Base64.DEFAULT).size
        }.getOrDefault(0)
    }
    Card {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
            Column(Modifier.weight(1f)) {
                Text(
                    sanitizePreview(req.purpose.ifEmpty { "署名要求" }),
                    fontSize = 19.sp,
                    fontWeight = FontWeight.SemiBold,
                    lineHeight = 26.sp,
                    color = Pwa.Text,
                )
                Spacer(Modifier.height(4.dp))
                Muted("${sanitizePreview(req.clientName.ifEmpty { "不明" })} / ${sizeLabel(req.dataSize)}")
                Muted("鍵 ${req.keyFingerprint.takeLast(16).ifEmpty { "不明" }}", mono = true)
                val origin = listOfNotNull(
                    req.clientProcess.takeIf { it.isNotEmpty() }?.let { "プロセス ${sanitizePreview(req.clientProcess)}" },
                    req.clientUser.takeIf { it.isNotEmpty() }?.let { "ユーザー ${sanitizePreview(req.clientUser)}" },
                ).joinToString(" · ")
                if (origin.isNotEmpty()) Muted("$origin（申告）")
                if (req.clientArgv.isNotEmpty()) {
                    Text(
                        sanitizePreview(req.clientArgv),
                        color = Pwa.Muted,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                    )
                }
            }
            Spacer(Modifier.width(16.dp))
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
            Spacer(Modifier.height(8.dp))
            Text(sanitizePreview(req.description), fontSize = 17.sp, lineHeight = 26.sp, color = Pwa.Text)
        }
        PreviewBlock(req)
        if (req.mode == "data") {
            if (!req.dataAvailable) {
                Spacer(Modifier.height(12.dp))
                Warn("この data モードの要求には本文がありません。内容は確認できないため署名できません。")
            }
            if (req.dataPreviewB64.isEmpty() || previewSize == 0) {
                Spacer(Modifier.height(12.dp))
                Warn("プレビューがないため、内容は確認できません。内容を確認してから承認してください。")
            } else if (req.dataSize > previewSize) {
                Spacer(Modifier.height(12.dp))
                Warn("大きいデータのため、内容の全体は端末で確認できません（先頭 ${sizeLabel(previewSize)} のみ）。")
            }
            if (tokenKey == null) {
                Spacer(Modifier.height(12.dp))
                Warn("この data モードの要求は、この端末に登録したセキュリティキー（token 鍵）と一致しません。署名しません。")
            }
        } else if (req.mode != "digest") {
            Spacer(Modifier.height(12.dp))
            Warn("未知のモードの要求です（${sanitizePreview(req.mode)}）。署名できません。")
        } else if (!req.dataAvailable) {
            Spacer(Modifier.height(12.dp))
            Warn("大きいデータのため、内容は端末に届いていません（digest のみ）。")
        } else if (req.dataSize > Approver.SMALL_DATA_LIMIT) {
            Spacer(Modifier.height(12.dp))
            Warn("大きいデータのため、内容の全体は端末で確認できません（先頭のみ）。")
        }
        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val canApprove = when (req.mode) {
                "digest" -> true
                "data" -> tokenKey != null && req.dataAvailable
                else -> false
            }
            PrimaryButton(
                when {
                    signing -> "署名しています..."
                    req.mode == "data" -> "承認（セキュリティキー）"
                    else -> "承認"
                },
                { vm.requestSign(req) },
                enabled = !busy && canApprove,
                modifier = Modifier.weight(1f),
            )
            PlainButton(
                "拒否",
                { vm.deny(req) },
                enabled = !busy,
                danger = true,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

/**
 * 署名対象の中身を出す。Compose の Text は文字列をそのまま描くだけで HTML や
 * マークアップを解釈しないが、制御文字と bidi の上書きは見た目を偽装できるので
 * 落とす（PWA の sanitizeText と同じ扱い＋bidi）。長さも 4KB で切る。
 */
@Composable
private fun PreviewBlock(req: PendingRequest) {
    val bytes = remember(req.id, req.dataPreviewB64) {
        if (req.dataPreviewB64.isEmpty()) null else runCatching {
            android.util.Base64.decode(req.dataPreviewB64, android.util.Base64.DEFAULT)
        }.getOrNull()
    }
    val binary = bytes != null && looksBinary(bytes)
    val body = if (bytes == null || binary) "" else sanitizePreview(
        String(bytes, 0, minOf(bytes.size, 4096), Charsets.UTF_8),
    )
    val lineCount = if (body.isEmpty()) 0 else body.count { it == '\n' } + 1
    var expanded by remember(req.id) { mutableStateOf(false) }
    val hex = remember(req.id, req.digestB64) {
        if (req.digestB64.isEmpty()) "" else runCatching {
            android.util.Base64.decode(req.digestB64, android.util.Base64.DEFAULT)
                .take(16).joinToString(" ") { "%02x".format(it) }
        }.getOrDefault("")
    }
    val isData = req.mode == "data"
    if (req.preview.isNotEmpty()) {
        Spacer(Modifier.height(8.dp))
        Muted(sanitizePreview(req.preview))
    }
    if (req.dataSha256.isNotEmpty()) {
        Spacer(Modifier.height(8.dp))
        Muted("data SHA-256: ${req.dataSha256}", mono = true)
    }
    if (isData && req.dataSize > 0) {
        Spacer(Modifier.height(4.dp))
        Muted("サイズ: ${sizeLabel(req.dataSize)}")
    }
    when {
        bytes == null -> {
            if (isData) {
                Spacer(Modifier.height(8.dp))
                Muted("プレビューはありません。内容は確認できません。")
            } else if (hex.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Muted("OpenPGP 署名 digest 先頭: $hex …", mono = true)
            }
        }
        binary -> {
            Spacer(Modifier.height(8.dp))
            Muted(
                if (isData) "${sizeLabel(req.dataSize)} のバイナリです。内容は表示できません（確認できません）。"
                else "${sizeLabel(req.dataSize)} のバイナリです。中身は表示しません。",
            )
            if (hex.isNotEmpty()) Muted("OpenPGP 署名 digest 先頭: $hex …", mono = true)
        }
        body.isNotEmpty() -> {
            Spacer(Modifier.height(12.dp))
            Surface(
                color = Pwa.Bg,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, Pwa.Line),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    body,
                    color = Pwa.Text,
                    fontSize = 13.sp,
                    lineHeight = 20.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = if (expanded) 60 else 8,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                    modifier = Modifier.padding(12.dp),
                )
            }
            if (lineCount > 8 || req.dataSize > 4096) {
                QuietButton(if (expanded) "閉じる" else "もっと見る") { expanded = !expanded }
            }
            if (isData) {
                if (bytes.size < req.dataSize) {
                    Muted("… 先頭 ${sizeLabel(bytes.size)} のみ表示（全体は確認できません / ${sizeLabel(req.dataSize)}）")
                }
            } else if (req.dataSize > 4096) {
                Muted("… 先頭 4KB のみ（全文は PWA で確認できます / ${sizeLabel(req.dataSize)}）")
            }
        }
        hex.isNotEmpty() -> {
            Spacer(Modifier.height(8.dp))
            Muted("OpenPGP 署名 digest 先頭: $hex …", mono = true)
        }
    }
}

/** 文字として見せると化ける中身か（PWA の looksBinary と同じ規則）。 */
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
            kotlinx.coroutines.delay(1000)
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

package work.chromoly.rga.desktop

import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import work.chromoly.rga.desktop.store.LinuxDeviceStore
import work.chromoly.rga.desktop.store.SecretServiceBackend

fun main() = application {
    val approver = remember {
        DesktopApprover(LinuxDeviceStore(SecretServiceBackend()))
    }
    DisposableEffect(Unit) {
        onDispose { approver.close() }
    }
    Window(
        onCloseRequest = ::exitApplication,
        title = "Remote GPG Agent",
        state = rememberWindowState(width = 460.dp, height = 840.dp),
    ) {
        RgaTheme {
            DesktopApp(approver)
        }
    }
}

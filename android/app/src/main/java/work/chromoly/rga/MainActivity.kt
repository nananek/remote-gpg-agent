package work.chromoly.rga

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import work.chromoly.rga.ui.RgaApp
import work.chromoly.rga.ui.RgaTheme

class MainActivity : ComponentActivity() {
    private val vm: Approver by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            // registerForActivityResult は fragment の版を要求する lint に引っかかる。
            // 結果を使わないので、素の requestPermissions で足りる。
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        setContent {
            RgaTheme { RgaApp(vm) }
        }
    }
}

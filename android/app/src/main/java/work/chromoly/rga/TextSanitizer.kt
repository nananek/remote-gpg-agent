package work.chromoly.rga

/**
 * サーバやクライアントが渡してきた表示用テキストを、見た目を偽装できない形にする。
 *
 * Compose の Text は HTML を解釈しないが、制御文字と bidi の上書きは
 * 「表示されている内容」と「論理的な内容」をずらせる。プレビューだけでなく、
 * 承認カードの説明・目的・クライアント名・通知本文にも同じ規則を当てる。
 */
private val controlChars = Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F]")
private val bidiControls = Regex("[\\u202A-\\u202E\\u2066-\\u2069]")

internal fun sanitizePreview(s: String): String =
    bidiControls.replace(controlChars.replace(s, "."), "")

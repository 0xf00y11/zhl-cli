rule php_eval_post {
  meta:
    author = "0xf00y11"
    license = "MIT"
  strings:
    $a = "eval($_POST[" nocase
    $b = "eval($_GET[" nocase
    $c = "eval($_REQUEST[" nocase
  condition:
    any of them
}

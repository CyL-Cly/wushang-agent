# Generates web_embed.cpp from panel-web assets so they can be compiled into the binary.
# Usage: cmake -DSRC_DIR=... -DOUT=... -P embed_web.cmake
function(emit name file)
  file(READ "${SRC_DIR}/${file}" hex HEX)
  string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${hex}")
  file(APPEND "${OUT}" "const unsigned char ${name}[] = {${bytes}0x00};\n")
  file(APPEND "${OUT}" "const unsigned long ${name}Size = sizeof(${name}) - 1;\n")
endfunction()
file(WRITE "${OUT}" "// Generated from panel-web by cmake/embed_web.cmake - do not edit.\n#include <cstddef>\nnamespace panel::web {\nextern const unsigned char kIndexHtml[]; extern const unsigned long kIndexHtmlSize;\nextern const unsigned char kAppJs[]; extern const unsigned long kAppJsSize;\nextern const unsigned char kStyleCss[]; extern const unsigned long kStyleCssSize;\n}\nnamespace panel::web {\n")
emit(kIndexHtml index.html)
emit(kAppJs app.js)
emit(kStyleCss style.css)
file(APPEND "${OUT}" "} // namespace panel::web\n")
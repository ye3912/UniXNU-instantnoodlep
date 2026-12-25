"""Verify and activate protected class C/D keys on the newly mounted RAM volume."""
from pathlib import Path

from build_r130_data import DATA_BYTES, qualify
from compile_r129 import build, once

HERE = Path(__file__).resolve().parent


def extend_stage(source):
    header = (HERE / 'IN2020FactoryMount.h').read_text()
    marker = 'static int\nin2020_format_test_file'
    source = once(source, marker, header + '\n' + marker)
    source = once(source, '#include <sys/param.h>',
                  '#include <sys/param.h>\n#include <sys/ubc.h>')
    source = once(source, '    return verified ? in2020_format_test_file(volume, context) : EAUTH;',
                  '''    if (!verified) {
        return EAUTH;
    }
    error = in2020_factory_classes(volume, actual, context);
    return error ? error : in2020_format_test_file(volume, context);''')
    source = once(source, '    const uint64_t before = in2020_ramdata_protected_ios();',
                  '''    const uint64_t before = in2020_ramdata_protected_ios();
    const uint64_t writes = in2020_ramdata_class_d_ios(true);
    const uint64_t reads = in2020_ramdata_class_d_ios(false);
    const char *step = "create";''')
    source = once(source, '        for (size_t i = 0; i < length; ++i) data[i]',
                  '        step = "write";\n        for (size_t i = 0; i < length; ++i) data[i]')
    source = once(source, '        if (!error) error = VNOP_FSYNC(file, MNT_WAIT, context);',
                  '''        if (!error) {
            step = "fsync";
            error = VNOP_FSYNC(file, MNT_WAIT, context);
        }
        if (!error) {
            step = "invalidate";
            error = ubc_msync(file, 0, length, NULL, UBC_INVALIDATE | UBC_PUSHDIRTY | UBC_SYNC);
        }''')
    source = once(source, '        error = vnode_open(path, O_NOFOLLOW | FREAD,',
                  '        step = "reopen";\n        error = vnode_open(path, O_NOFOLLOW | FREAD,')
    source = once(source, '        VATTR_WANTED(&attr, va_dataprotect_class);',
                  '        step = "class";\n        VATTR_WANTED(&attr, va_dataprotect_class);')
    source = once(source, '        memset(data, 0, length);',
                  '        step = "read";\n        memset(data, 0, length);')
    return once(source, '    if (!error && processed == 0) error = EAUTH;',
                '''    const uint64_t write_delta = in2020_ramdata_class_d_ios(true) - writes;
    const uint64_t read_delta = in2020_ramdata_class_d_ios(false) - reads;
    if (!error && (!write_delta || !read_delta)) {
        step = "cpx";
        error = EAUTH;
    }
    printf("SMPROT132 CLASS_IO step=%s errno=%d writes=%llu reads=%llu\\n",
        error ? step : "complete", error, write_delta, read_delta);''')


if __name__ == '__main__':
    build('r132-class-d', DATA_BYTES, qualify, extend_stage, ('-DIN2020_FACTORY_DATA_CLASSES=1',))

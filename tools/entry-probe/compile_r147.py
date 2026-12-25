"""Observe the original display enumeration and open path without changing policy."""
from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exec_source, exit_source
from compile_r146 import HERE, compile_display, launch

STAGE = 'r147-display-client'
TRACE = HERE / 'IN2020DisplayTrace.inc'
REL = 'iokit/Kernel/IOUserClient.cpp'


def inject(source, function, end_marker, edits):
    start = source.index('\n' + function + '(')
    end = source.index(end_marker, start)
    part = source[start:end]
    for anchor, extra in edits:
        part = once(part, anchor, extra)
    return source[:start] + part + source[end:]


def traced_source(source):
    start = source.index('/* Routine io_iterator_next */')
    source = source[:start] + TRACE.read_text() + '\n' + source[start:]
    found = '\t\t*object = obj;'
    source = inject(source, 'is_io_iterator_next', '\n\n/* Routine ', (
        (found, found + '\n\t\tin2020_display_next(OSDynamicCast(IORegistryEntry, obj));'),
    ))
    for function, lookup, path in (
        ('is_io_registry_entry_from_path', '\tentry = IORegistryEntry::fromPath( path );', 'path'),
        ('is_io_registry_entry_from_path_ool', '\t\tentry = IORegistryEntry::fromPath(cpath);', 'cpath'),
    ):
        source = inject(source, function, '\n\treturn ', (
            (lookup, lookup + f'\n{lookup[:len(lookup) - len(lookup.lstrip())]}in2020_display_path({path}, entry);'),
        ))
    children = '\t*iterator = IOUserIterator::withIterator(entry->getChildIterator(\n\t\t    IORegistryEntry::getPlane( plane )));'
    source = once(source, children, children + '\n\tin2020_display_children(entry, plane, *iterator != nullptr);')
    for function, selection in (
        ('is_io_registry_entry_get_property', 'kIOReturnNotFound'),
        ('is_io_registry_entry_get_property_bin_buf', 'err'),
    ):
        denied = '\t\treturn kIOReturnNotPermitted;'
        missing = '\t\treturn ' + selection + ';'
        done = '\ts->release();\n\tobj->release();'
        source = inject(source, function, '\n\n/* Routine io_registry_entry_', (
            (denied, '\t\tin2020_display_property(property_name, nullptr, kIOReturnNotPermitted);\n' + denied),
            (missing, '\t\tin2020_display_property(property_name, nullptr, ' + selection + ');\n' + missing),
            (done, '\tin2020_display_property(property_name, obj, err);\n' + done),
        ))
    anchors = (
        ('\t\t*existing = IOUserIterator::withIterator(IOService::getMatchingServices( dict ));',
         '\t\tin2020_display_match(dict, "iterator", *existing != nullptr);'),
        ('\t\t*service = IOService::copyMatchingService( dict );',
         '\t\tin2020_display_match(dict, "service", *service != nullptr);'),
        ('\t\tnotify = IOService::addMatchingNotification( sym, dict,\n\t\t    &userNotify->_handler, userNotify );',
         '\t\tin2020_display_match(dict, "notification", notify != nullptr);'),
    )
    for anchor, log in anchors:
        source = once(source, anchor, anchor + '\n' + log)
    open_policy = '\tif (open_service_policy != 0) {'
    source = once(source, open_policy, open_policy +
                  '\n\t\tin2020_display_open(service, connect_type, kIOReturnNotPermitted, "policy");')
    result = '\t*connection = client;\n\t*result = res;'
    return once(source, result, result + '\n\tin2020_display_open(service, connect_type, res, "result");')


def compile_trace(scope):
    compile_display(scope)
    source = scope['source'] / REL
    candidate = scope['w'] / source.name
    candidate.write_text(traced_source(source.read_text()))
    binding = compile_replacement(scope, REL, candidate, [], 'r147-display-match', record_suffix='.cpo.json')
    scope['new'](scope['E'] / 'display-match-source.json', binding)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, lambda code: launch(code).replace('SMLAUNCH146', 'SMLAUNCH147')),
                  live_provider, compile_trace, exit_source, exec_source)

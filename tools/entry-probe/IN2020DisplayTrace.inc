/* SPDX-License-Identifier: MIT */
// A bounded observer around the original IOKit entry points and decisions.
static bool
in2020_display_caller(char (&name)[32])
{
    static unsigned budget;
    if (__atomic_load_n(&budget, __ATOMIC_RELAXED) >= 48) {
        return false;
    }
    proc_selfname(name, sizeof(name));
    if (strcmp(name, "backboardd") && strcmp(name, "SpringBoard")) {
        return false;
    }
    return __atomic_fetch_add(&budget, 1u, __ATOMIC_RELAXED) < 48;
}

static void
in2020_display_path(const char *path, IORegistryEntry *entry)
{
    if (strcmp(path, "IODeviceTree:/arm-io")) {
        return;
    }
    char task[32] = {};
    if (in2020_display_caller(task)) {
        IOLog("SMDISPLAY147 PATH proc=%s arm_io=%u\n", task, entry != nullptr);
    }
}

static void
in2020_display_children(IORegistryEntry *entry, const char *plane, bool iterator)
{
    if (strcmp(plane, "IODeviceTree") || strcmp(entry->getName(), "arm-io")) {
        return;
    }
    char task[32] = {};
    if (in2020_display_caller(task)) {
        IOLog("SMDISPLAY147 CHILDREN proc=%s iterator=%u\n", task, iterator);
    }
}

static void
in2020_display_property(const char *key, OSObject *object, IOReturn result)
{
    if (strcmp(key, "device_type") && strcmp(key, "compatible") &&
        strcmp(key, "canvas-width") && strcmp(key, "canvas-height")) {
        return;
    }
    char task[32] = {};
    if (!in2020_display_caller(task)) {
        return;
    }
    const OSData *data = OSDynamicCast(OSData, object);
    const unsigned bytes = data ? data->getLength() : 0;
    static constexpr char display[] = "display-subsystem";
    static constexpr char gop[] = "unixnu,kebab-gop-display";
    const bool screen = bytes == sizeof(display) && !memcmp(data->getBytesNoCopy(), display, sizeof(display));
    const bool compatible = bytes == sizeof(gop) && !memcmp(data->getBytesNoCopy(), gop, sizeof(gop));
    IOLog("SMDISPLAY147 PROPERTY proc=%s key=%s rc=0x%x bytes=%u display=%u gop=%u\n",
        task, key, result, bytes, screen, compatible);
}

static void
in2020_display_match(OSDictionary *dictionary, const char *operation, bool result)
{
    const OSString *name = OSDynamicCast(OSString, dictionary->getObject("IOProviderClass"));
    if (!name) {
        name = OSDynamicCast(OSString, dictionary->getObject("IONameMatch"));
    }
    if (!name || (!name->isEqualTo("IOMobileFramebuffer") && !name->isEqualTo("AppleCLCD") &&
        !name->isEqualTo("unixnu,kebab-gop-display"))) {
        return;
    }
    char task[32] = {};
    if (in2020_display_caller(task)) {
        IOLog("SMDISPLAY147 MATCH proc=%s op=%s class=%s found=%u\n",
            task, operation, name->getCStringNoCopy(), result);
    }
}

static void
in2020_display_next(IORegistryEntry *entry)
{
    if (!entry) {
        return;
    }
    const bool framebuffer = !strcmp(entry->getMetaClass()->getClassName(), "AppleCLCD");
    const bool nub = !strcmp(entry->getName(), "kebab-display");
    if (!framebuffer && !nub) {
        return;
    }
    char task[32] = {};
    if (in2020_display_caller(task)) {
        IOLog("SMDISPLAY147 ITEM proc=%s framebuffer=%u nub=%u\n", task, framebuffer, nub);
    }
}

static void
in2020_display_open(IOService *service, uint32_t type, kern_return_t result, const char *phase)
{
    if (strcmp(service->getMetaClass()->getClassName(), "AppleCLCD")) {
        return;
    }
    char task[32] = {};
    if (in2020_display_caller(task)) {
        IOLog("SMDISPLAY147 OPEN proc=%s phase=%s type=%u rc=0x%x\n", task, phase, type, result);
    }
}

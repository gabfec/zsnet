// The public C headers, translated to Zig for the unit tests (see build.zig): they check that the structs of
// src/capi/types.zig have the layout of the C API.
#include <scion/scion.h>
#include <scion/scion_path.h>
#include <scion/scion_policy.h>
#include <scion/scion_scmp.h>
#include <scion/scion_selector.h>
#include <scion/scion_timestamp.h>
#include <scion/scion_topology.h>

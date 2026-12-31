// SPDX-License-Identifier: GPL-2.0
/* The eBPF object cannot take vmlog_abi.h, so vmlog_e.h restates the record layout.
 * Compiled with the loader, for these lines alone: a divergence is a build error. */
#include <stdint.h>
#include <linux/types.h>
#include <assert.h>
#include "vmlog_e.h"
#include "vmlog_abi.h"
static_assert(VL_CHUNK_SIZE     == BPF_CHUNK_SIZE,      "chunk size drifted");
static_assert(VL_BASE_HDR_SIZE  == BASE_HDR_SIZE,       "base header size drifted");
static_assert(VL_OFF_META       == BASE_OFF_META,       "meta offset drifted");
static_assert(VL_OFF_TS         == BASE_OFF_TS,         "ts offset drifted");
static_assert(VL_OFF_WIDTH_DESC == BASE_OFF_WIDTH_DESC, "width_desc offset drifted");
static_assert(VL_OFF_PAYLOAD    == BASE_OFF_PAYLOAD,    "payload offset drifted");
static_assert(VL_PAYLOAD_CAP    == BASE_PAYLOAD_CAP,    "payload cap drifted");
static_assert(VL_RECORD_ID_MASK == RECORD_ID_MASK,      "record id mask drifted");
static_assert(VL_BODY_FLAG      == BODY_FLAG,           "body flag drifted");
static_assert(VL_BODY_HDR_SIZE  == BODY_HDR_SIZE,       "body header size drifted");
static_assert(VL_BODY_PAYLOAD   == BODY_PAYLOAD_SIZE,   "body payload size drifted");
static_assert(VL_BODY_OFF_TID   == BODY_OFF_OWNER_TID,  "body tid offset drifted");
static_assert(VL_BODY_OFF_META  == BODY_OFF_META,       "body meta offset drifted");
static_assert(VL_BODY_OFF_IDXLO == BODY_OFF_IDXLO,      "body idxlo offset drifted");
static_assert(VL_BODY_MAGIC     == BODY_MAGIC,          "body magic drifted");
static_assert(VL_BODY_TYPE_SHIFT== BODY_TYPE_SHIFT,     "body type shift drifted");
static_assert(VL_BODY_TRUNC     == BODY_TRUNC,          "body trunc drifted");
static_assert(VL_BODY_END       == BODY_END,            "body end drifted");
static_assert(VL_BODY_TYPE_S    == BODY_TYPE_S,         "body type S drifted");
static_assert(VL_BODY_TYPE_D    == BODY_TYPE_D,         "body type D drifted");
static_assert(VL_BODY_TYPE_SA   == BODY_TYPE_SA,        "body type SA drifted");
static_assert(VL_MAX_DATA_LEN   == MAX_DATA_LEN,        "max data len drifted");
static_assert(VL_RID_EXEC_IMAGE  == EXEC_IMAGE,          "record id of an exec image drifted");

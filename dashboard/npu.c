#include <QnnInterface.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define TRY(x)                                                                 \
  do {                                                                         \
    Qnn_ErrorHandle_t rc = (x);                                                \
    if (rc) {                                                                  \
      printf("%s: error %lu\n", #x, (unsigned long)(rc & 65535));              \
      return 1;                                                                \
    }                                                                          \
  } while (0)
static long now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000L + t.tv_nsec;
}
#define N 65536
static unsigned char in[N], out[N];
int main(void) {
  setbuf(stdout, NULL);
  void *l = dlopen("/odm/lib64/aiframe/libQnnHtp.so", RTLD_NOW | RTLD_LOCAL);
  if (!l) {
    puts(dlerror());
    return 1;
  }
  __typeof__(&QnnInterface_getProviders) get =
      dlsym(l, "QnnInterface_getProviders");
  if (!get) {
    puts(dlerror());
    return 1;
  }
  const QnnInterface_t **p;
  uint32_t n = 0;
  TRY(get(&p, &n));
  if (!n)
    return 1;
  Qnn_Version_t v = p[0]->apiVersion.coreApiVersion;
  printf("HTP QNN %u.%u backend=%u\n", v.major, v.minor, p[0]->backendId);
  if (v.major != QNN_API_VERSION_MAJOR || v.minor < QNN_API_VERSION_MINOR ||
      p[0]->backendId != 6)
    return 1;
  const QNN_INTERFACE_VER_TYPE *q = &p[0]->QNN_INTERFACE_VER_NAME;
  Qnn_BackendHandle_t b;
  Qnn_DeviceHandle_t d;
  Qnn_ContextHandle_t c;
  Qnn_GraphHandle_t g;
  TRY(q->backendCreate(NULL, NULL, &b));
  TRY(q->deviceCreate(NULL, NULL, &d));
  TRY(q->contextCreate(b, d, NULL, &c));
  TRY(q->graphCreate(c, "lilyRelu", NULL, &g));
  uint32_t dims[] = {1, 32, 32, 64};
  Qnn_Tensor_t t[2] = {QNN_TENSOR_INIT, QNN_TENSOR_INIT};
  for (int i = 0; i < 2; i++) {
    Qnn_TensorV1_t *a = &t[i].v1;
    a->name = i ? "output" : "input";
    a->type = i ? QNN_TENSOR_TYPE_APP_READ : QNN_TENSOR_TYPE_APP_WRITE;
    a->dataType = QNN_DATATYPE_UFIXED_POINT_8;
    a->rank = 4;
    a->dimensions = dims;
    a->memType = QNN_TENSORMEMTYPE_RAW;
    a->quantizeParams.encodingDefinition = QNN_DEFINITION_DEFINED;
    a->quantizeParams.quantizationEncoding =
        QNN_QUANTIZATION_ENCODING_SCALE_OFFSET;
    a->quantizeParams.scaleOffsetEncoding =
        (Qnn_ScaleOffset_t){.scale = 0.125f, .offset = -128};
    TRY(q->tensorCreateGraphTensor(g, &t[i]));
  }
  Qnn_OpConfig_t op = QNN_OPCONFIG_INIT;
  op.v1.name = "relu";
  op.v1.packageName = "qti.aisw";
  op.v1.typeName = "Relu";
  op.v1.numOfInputs = 1;
  op.v1.inputTensors = t;
  op.v1.numOfOutputs = 1;
  op.v1.outputTensors = t + 1;
  TRY(q->graphAddNode(g, op));
  TRY(q->graphFinalize(g, NULL, NULL));
  t[0].v1.clientBuf = (Qnn_ClientBuffer_t){in, N};
  t[1].v1.clientBuf = (Qnn_ClientBuffer_t){out, N};
  long total = 0;
  for (int j = 0; j < 6; j++) {
    for (int i = 0; i < N; i++) {
      in[i] = (i + j * 31) % 256;
      out[i] = 0;
    }
    long start = now();
    TRY(q->graphExecute(g, t, 1, t + 1, 1, NULL, NULL));
    long elapsed = now() - start;
    if (j)
      total += elapsed;
    for (int i = 0; i < N; i++)
      if (out[i] != (in[i] < 128 ? 128 : in[i])) {
        printf("mismatch %d %u\n", i, out[i]);
        return 1;
      }
  }
  TRY(q->contextFree(c, NULL));
  TRY(q->deviceFree(d));
  TRY(q->backendFree(b));
  printf("HTP PASS avg_ns=%ld\n", total / 5);
  return 0;
}

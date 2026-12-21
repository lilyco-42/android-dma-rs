#include <android/NeuralNetworks.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
// Minimal OpenCL 1.2 ABI, Android arm64. No CPU device fallback.
typedef void *H;
typedef unsigned U;
typedef unsigned long L;
#define LOAD(type, name, ...)                                                  \
  type (*name)(__VA_ARGS__) = dlsym(lib, #name);                               \
  if (!name) {                                                                 \
    puts(dlerror());                                                           \
    exit(1);                                                                   \
  }
#define CHECK(expr)                                                            \
  do {                                                                         \
    int status = (expr);                                                       \
    if (status) {                                                              \
      fprintf(stderr, "%s: %d\n", #expr, status);                              \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
static void devices(void) {
  U n = 0;
  int r = ANeuralNetworks_getDeviceCount(&n);
  printf("NNAPI status=%d count=%u\n", r, n);
  for (U i = 0; i < n; i++) {
    ANeuralNetworksDevice *d;
    const char *s;
    int t;
    if (!ANeuralNetworks_getDevice(i, &d) &&
        !ANeuralNetworksDevice_getName(d, &s) &&
        !ANeuralNetworksDevice_getType(d, &t))
      printf("NNAPI %s type=%d\n", s, t);
  }
}
int gpu(int src, int dst, size_t len) {
  devices();
  void *lib = dlopen("/vendor/lib64/libOpenCL.so", RTLD_NOW);
  if (!lib) {
    puts(dlerror());
    return 1;
  }
  LOAD(int, clGetPlatformIDs, U, H *, U *)
  LOAD(int, clGetDeviceIDs, H, L, U, H *, U *)
  LOAD(int, clGetDeviceInfo, H, U, size_t, void *, size_t *)
  LOAD(H, clCreateContext, const long *, U, const H *,
       void (*)(const char *, const void *, size_t, void *), void *, int *)
  LOAD(H, clCreateCommandQueue, H, H, L, int *)
  LOAD(H, clCreateBuffer, H, L, size_t, void *, int *)
  LOAD(H, clCreateProgramWithSource, H, U, const char **, const size_t *, int *)
  LOAD(int, clBuildProgram, H, U, const H *, const char *, void (*)(H, void *),
       void *)
  LOAD(H, clCreateKernel, H, const char *, int *)
  LOAD(int, clSetKernelArg, H, U, size_t, const void *)
  LOAD(int, clEnqueueNDRangeKernel, H, H, U, const size_t *, const size_t *,
       const size_t *, U, const H *, H *)
  LOAD(int, clFinish, H)
  LOAD(int, clGetEventProfilingInfo, H, U, size_t, void *, size_t *)
  LOAD(int, clReleaseEvent, H)
  LOAD(int, clReleaseKernel, H)
  LOAD(int, clReleaseProgram, H)
  LOAD(int, clReleaseMemObject, H)
  LOAD(int, clReleaseCommandQueue, H)
  LOAD(int, clReleaseContext, H)
  H p, g;
  int e;
  char buf[16384];
  U pad;
  CHECK(clGetPlatformIDs(1, &p, NULL));
  CHECK(clGetDeviceIDs(p, 4, 1, &g, NULL));
  CHECK(clGetDeviceInfo(g, 0x102b, sizeof buf, buf, NULL));
  printf("GPU: %s\n", buf);
  CHECK(clGetDeviceInfo(g, 0x1030, sizeof buf, buf, NULL));
  if (!strstr(buf, "cl_qcom_dmabuf_host_ptr")) {
    puts("no DMA-BUF import");
    return 1;
  }
  CHECK(clGetDeviceInfo(g, 0x40a0, sizeof pad, &pad, NULL));
  printf("padding=%u\n", pad);
  if (pad > 65536)
    return 1;
  H ctx = clCreateContext(NULL, 1, &g, NULL, NULL, &e);
  CHECK(e);
  H q = clCreateCommandQueue(ctx, g, 2, &e);
  CHECK(e);
  const char *code = "kernel void transform(global const uchar *a,global uchar "
                     "*b){size_t i=get_global_id(0); b[i]=a[i]^0x5a;}";
  H prog = clCreateProgramWithSource(ctx, 1, &code, NULL, &e);
  CHECK(e);
  CHECK(clBuildProgram(prog, 1, &g, NULL, NULL, NULL));
  H k = clCreateKernel(prog, "transform", &e);
  CHECK(e);
  H mem[2];
  void *ptr[2];
  for (U i = 0; i < 2; i++) {
    int fd = i ? dst : src;
    ptr[i] = mmap(NULL, len + 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr[i] == MAP_FAILED) {
      perror("mmap");
      return 1;
    }
    // CL_MEM_DMABUF_HOST_PTR_QCOM, CL_MEM_HOST_WRITEBACK_QCOM
    struct {
      U kind, cache;
      int fd;
      void *host;
    } desc = {0x411d, 0x40a5, fd, ptr[i]};
    mem[i] = clCreateBuffer(ctx, (1UL << 29) | 8 | (i ? 2 : 4), len, &desc, &e);
    CHECK(e);
    CHECK(clSetKernelArg(k, i, sizeof(H), &mem[i]));
  }
  H event;
  CHECK(clEnqueueNDRangeKernel(q, k, 1, NULL, &len, NULL, 0, NULL, &event));
  CHECK(clFinish(q));
  L start, end;
  CHECK(clGetEventProfilingInfo(event, 0x1282, sizeof start, &start, NULL));
  CHECK(clGetEventProfilingInfo(event, 0x1283, sizeof end, &end, NULL));
  printf("GPU start=%lu end=%lu elapsed=%lu ns\n", start, end, end - start);
  CHECK(clReleaseEvent(event));
  CHECK(clReleaseKernel(k));
  CHECK(clReleaseProgram(prog));
  for (int i = 0; i < 2; i++)
    CHECK(clReleaseMemObject(mem[i]));
  CHECK(clReleaseCommandQueue(q));
  CHECK(clReleaseContext(ctx));
  for (int i = 0; i < 2; i++)
    munmap(ptr[i], len + 65536);
  fflush(stdout);
  return 0;
}

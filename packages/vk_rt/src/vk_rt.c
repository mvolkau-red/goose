/* Zero-SDK Vulkan 1.1+ Compute Runtime for Gfork (`packages/vk_rt`).
 * Dynamically loads `vulkan-1.dll` (Windows), `libvulkan.so.1` (Linux/WSL2),
 * or `libMoltenVK.dylib` (macOS) via LoadLibraryA/dlopen — zero Vulkan SDK headers
 * or link-time dependencies required.
 */
#include "goose.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
typedef HMODULE vk_dl_t;
static vk_dl_t vk_dl_open(const char *p) { return LoadLibraryExA(p, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32); }
static void *vk_dl_sym(vk_dl_t h, const char *s) { return (void *)GetProcAddress(h, s); }
static double vk_now_ms(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}
#if defined(_WIN32) && !defined(_WIN64)
#define VK_CALL __stdcall
#else
#define VK_CALL
#endif
#else
#include <dlfcn.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
typedef void *vk_dl_t;
static vk_dl_t vk_dl_open(const char *p) { return dlopen(p, RTLD_LAZY | RTLD_LOCAL); }
static void *vk_dl_sym(vk_dl_t h, const char *s) { return dlsym(h, s); }
static double vk_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}
#define VK_CALL
#endif

/* ---- Goose C-ABI slice types (matching #pragma pack(1) ABI) ---- */
#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } gvk_sl_cu8;
typedef struct { uint8_t *data; int64_t len; } gvk_sl_u8;
typedef struct { float *data; int64_t len; } gvk_sl_f32;
typedef struct { uint32_t *data; int64_t len; } gvk_sl_u32;
typedef struct { const uint32_t *data; int64_t len; } gvk_sl_cu32;
typedef struct { int32_t *data; int64_t len; } gvk_sl_i32;
typedef struct { uint64_t *data; int64_t len; } gvk_sl_u64;
typedef struct { const uint64_t *data; int64_t len; } gvk_sl_cu64;

/* Matching src/gfx_blob.h `gs_gfx_blob_header` (56 bytes). */
typedef struct {
    char magic[4];
    uint16_t version;
    uint8_t stage;
    uint8_t num_inputs;
    uint32_t local_size[3];
    uint16_t num_samplers;
    uint16_t num_storage_textures_ro;
    uint16_t num_storage_textures_rw;
    uint16_t num_storage_buffers_ro;
    uint16_t num_storage_buffers_rw;
    uint16_t num_uniform_buffers;
    uint32_t spirv_offset;
    uint32_t spirv_size;
    uint32_t msl_offset;
    uint32_t msl_size;
    uint32_t hlsl_offset;
    uint32_t hlsl_size;
} gvk_gshd_hdr;
#pragma pack(pop)

/* ---- Minimal frozen Vulkan 1.0/1.1 ABI typedefs & constants ---- */
typedef int32_t  VkResult;
typedef uint32_t VkBool32;
typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef struct VkInstance_T       *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T         *VkDevice;
typedef struct VkQueue_T          *VkQueue;
typedef struct VkCommandBuffer_T  *VkCommandBuffer;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkBuffer;
typedef uint64_t VkShaderModule;
typedef uint64_t VkDescriptorSetLayout;
typedef uint64_t VkPipelineLayout;
typedef uint64_t VkPipeline;
typedef uint64_t VkPipelineCache;
typedef uint64_t VkDescriptorPool;
typedef uint64_t VkDescriptorSet;
typedef uint64_t VkCommandPool;
typedef uint64_t VkFence;
typedef uint64_t VkQueryPool;
typedef uint64_t VkSemaphore;
typedef void (VK_CALL *PFN_vkVoidFunction)(void);

#define VK_SUCCESS 0
#define VK_NOT_READY 1
#define VK_TIMEOUT 2
#define VK_INCOMPLETE 5
#define VK_ERROR_DEVICE_LOST (-4)
#define VK_WHOLE_SIZE (~0ULL)
#define VK_MAKE_API_VERSION(v, ma, mi, pa) ((((uint32_t)(v))<<29)|(((uint32_t)(ma))<<22)|(((uint32_t)(mi))<<12)|((uint32_t)(pa)))

#define VK_STYPE_APPLICATION_INFO                  0
#define VK_STYPE_INSTANCE_CREATE_INFO              1
#define VK_STYPE_DEVICE_QUEUE_CREATE_INFO          2
#define VK_STYPE_DEVICE_CREATE_INFO                3
#define VK_STYPE_SUBMIT_INFO                       4
#define VK_STYPE_MEMORY_ALLOCATE_INFO              5
#define VK_STYPE_MAPPED_MEMORY_RANGE               6
#define VK_STYPE_FENCE_CREATE_INFO                 8
#define VK_STYPE_QUERY_POOL_CREATE_INFO           11
#define VK_STYPE_BUFFER_CREATE_INFO               12
#define VK_STYPE_SHADER_MODULE_CREATE_INFO        16
#define VK_STYPE_PIPELINE_CACHE_CREATE_INFO       17
#define VK_STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO 18
#define VK_STYPE_COMPUTE_PIPELINE_CREATE_INFO     29
#define VK_STYPE_PIPELINE_LAYOUT_CREATE_INFO      30
#define VK_STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO 32
#define VK_STYPE_DESCRIPTOR_POOL_CREATE_INFO      33
#define VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO     34
#define VK_STYPE_WRITE_DESCRIPTOR_SET             35
#define VK_STYPE_COMMAND_POOL_CREATE_INFO         39
#define VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO     40
#define VK_STYPE_COMMAND_BUFFER_BEGIN_INFO        42
#define VK_STYPE_MEMORY_BARRIER                   46
#define VK_STYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO   1000072008u
#define VK_STYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT  1000178000u
#define VK_STYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT   1000178001u
#define VK_STYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT 1000178002u
#define VK_STYPE_PHYSICAL_DEVICE_FEATURES_2           1000059000u
#define VK_STYPE_PHYSICAL_DEVICE_PROPERTIES_2         1000059001u
#define VK_STYPE_PHYSICAL_DEVICE_SHADER_ATOMIC_INT64_FEATURES 1000180000u
#define VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT              0x00000080u

#define VK_QUEUE_GRAPHICS_BIT           0x00000001u
#define VK_QUEUE_COMPUTE_BIT            0x00000002u
#define VK_QUEUE_TRANSFER_BIT           0x00000004u
#define VK_SHARING_MODE_CONCURRENT      1u
#define VK_MEM_DEVICE_LOCAL_BIT         0x00000001u
#define VK_MEM_HOST_VISIBLE_BIT         0x00000002u
#define VK_MEM_HOST_COHERENT_BIT        0x00000004u
#define VK_MEM_HOST_CACHED_BIT          0x00000008u
#define VK_BUF_TRANSFER_SRC_BIT         0x00000001u
#define VK_BUF_TRANSFER_DST_BIT         0x00000002u
#define VK_BUF_UNIFORM_BUFFER_BIT       0x00000010u
#define VK_BUF_STORAGE_BUFFER_BIT       0x00000020u
#define VK_SHADER_STAGE_COMPUTE_BIT     0x00000020u
#define VK_DESC_UNIFORM_BUFFER          6u
#define VK_DESC_STORAGE_BUFFER          7u
#define VK_DESC_UNIFORM_BUFFER_DYNAMIC  8u
#define VK_CMD_POOL_RESET_BIT           0x00000002u
#define VK_CMD_BUF_ONE_TIME_SUBMIT_BIT  0x00000001u
#define VK_PIPELINE_BIND_COMPUTE        1u
#define VK_STAGE_COMPUTE_BIT            0x00000800u
#define VK_STAGE_TRANSFER_BIT           0x00001000u
#define VK_STAGE_HOST_BIT               0x00004000u
#define VK_ACCESS_SHADER_READ_BIT       0x00000020u
#define VK_ACCESS_SHADER_WRITE_BIT      0x00000040u
#define VK_ACCESS_TRANSFER_READ_BIT     0x00000800u
#define VK_ACCESS_TRANSFER_WRITE_BIT    0x00001000u
#define VK_ACCESS_HOST_READ_BIT         0x00002000u
#define VK_QUERY_TYPE_TIMESTAMP         2u
#define VK_QUERY_RESULT_64_BIT          0x00000001u
#define VK_QUERY_RESULT_WAIT_BIT        0x00000002u
#define VK_PDEV_INTEGRATED_GPU          1u
#define VK_PDEV_DISCRETE_GPU            2u
#define VK_INST_ENUMERATE_PORTABILITY_BIT 0x00000001u

typedef struct { uint32_t width, height, depth; } VkExtent3D;
typedef struct { uint32_t sType; const void *pNext; const char *pApplicationName; uint32_t applicationVersion; const char *pEngineName; uint32_t engineVersion; uint32_t apiVersion; } VkApplicationInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const VkApplicationInfo *pApplicationInfo; uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames; uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames; } VkInstanceCreateInfo;
typedef struct { char extensionName[256]; uint32_t specVersion; } VkExtensionProperties;
typedef struct { uint32_t queueFlags; uint32_t queueCount; uint32_t timestampValidBits; VkExtent3D minImageTransferGranularity; } VkQueueFamilyProperties;
typedef struct { uint32_t propertyFlags; uint32_t heapIndex; } VkMemoryType;
typedef struct { VkDeviceSize size; VkFlags flags; } VkMemoryHeap;
typedef struct { uint32_t memoryTypeCount; VkMemoryType memoryTypes[32]; uint32_t memoryHeapCount; VkMemoryHeap memoryHeaps[16]; } VkPhysicalDeviceMemoryProperties;
typedef struct { VkDeviceSize size; VkDeviceSize alignment; uint32_t memoryTypeBits; } VkMemoryRequirements;

typedef struct {
    uint32_t maxImageDimension1D, maxImageDimension2D, maxImageDimension3D, maxImageDimensionCube;
    uint32_t maxImageArrayLayers, maxTexelBufferElements, maxUniformBufferRange, maxStorageBufferRange;
    uint32_t maxPushConstantsSize, maxMemoryAllocationCount, maxSamplerAllocationCount;
    VkDeviceSize bufferImageGranularity, sparseAddressSpaceSize;
    uint32_t maxBoundDescriptorSets, maxPerStageDescriptorSamplers, maxPerStageDescriptorUniformBuffers;
    uint32_t maxPerStageDescriptorStorageBuffers, maxPerStageDescriptorSampledImages;
    uint32_t maxPerStageDescriptorStorageImages, maxPerStageDescriptorInputAttachments, maxPerStageResources;
    uint32_t maxDescriptorSetSamplers, maxDescriptorSetUniformBuffers, maxDescriptorSetUniformBuffersDynamic;
    uint32_t maxDescriptorSetStorageBuffers, maxDescriptorSetStorageBuffersDynamic;
    uint32_t maxDescriptorSetSampledImages, maxDescriptorSetStorageImages, maxDescriptorSetInputAttachments;
    uint32_t maxVertexInputAttributes, maxVertexInputBindings, maxVertexInputAttributeOffset;
    uint32_t maxVertexInputBindingStride, maxVertexOutputComponents, maxTessellationGenerationLevel;
    uint32_t maxTessellationPatchSize, maxTessellationControlPerVertexInputComponents;
    uint32_t maxTessellationControlPerVertexOutputComponents, maxTessellationControlPerPatchOutputComponents;
    uint32_t maxTessellationControlTotalOutputComponents, maxTessellationEvaluationInputComponents;
    uint32_t maxTessellationEvaluationOutputComponents, maxGeometryShaderInvocations;
    uint32_t maxGeometryInputComponents, maxGeometryOutputComponents, maxGeometryOutputVertices;
    uint32_t maxGeometryTotalOutputComponents, maxFragmentInputComponents, maxFragmentOutputAttachments;
    uint32_t maxFragmentDualSrcAttachments, maxFragmentCombinedOutputResources;
    uint32_t maxComputeSharedMemorySize, maxComputeWorkGroupCount[3], maxComputeWorkGroupInvocations;
    uint32_t maxComputeWorkGroupSize[3], subPixelPrecisionBits, subTexelPrecisionBits, mipmapPrecisionBits;
    uint32_t maxDrawIndexedIndexValue, maxDrawIndirectCount;
    float maxSamplerLodBias, maxSamplerAnisotropy;
    uint32_t maxViewports, maxViewportDimensions[2];
    float viewportBoundsRange[2];
    uint32_t viewportSubPixelBits;
    size_t minMemoryMapAlignment;
    VkDeviceSize minTexelBufferOffsetAlignment, minUniformBufferOffsetAlignment, minStorageBufferOffsetAlignment;
    int32_t minTexelOffset; uint32_t maxTexelOffset;
    int32_t minTexelGatherOffset; uint32_t maxTexelGatherOffset;
    float minInterpolationOffset, maxInterpolationOffset;
    uint32_t subPixelInterpolationOffsetBits, maxFramebufferWidth, maxFramebufferHeight, maxFramebufferLayers;
    VkFlags framebufferColorSampleCounts, framebufferDepthSampleCounts, framebufferStencilSampleCounts;
    VkFlags framebufferNoAttachmentsSampleCounts;
    uint32_t maxColorAttachments;
    VkFlags sampledImageColorSampleCounts, sampledImageIntegerSampleCounts, sampledImageDepthSampleCounts;
    VkFlags sampledImageStencilSampleCounts, storageImageSampleCounts;
    uint32_t maxSampleMaskWords;
    VkBool32 timestampComputeAndGraphics;
    float timestampPeriod;
    uint32_t maxClipDistances, maxCullDistances, maxCombinedClipAndCullDistances, discreteQueuePriorities;
    float pointSizeRange[2], lineWidthRange[2], pointSizeGranularity, lineWidthGranularity;
    VkBool32 strictLines, standardSampleLocations;
    VkDeviceSize optimalBufferCopyOffsetAlignment, optimalBufferCopyRowPitchAlignment, nonCoherentAtomSize;
} VkPhysicalDeviceLimits;

typedef struct {
    VkBool32 residencyStandard2DBlockShape, residencyStandard2DMultisampleBlockShape;
    VkBool32 residencyStandard3DBlockShape, residencyAlignedMipSize, residencyNonResidentStrict;
} VkPhysicalDeviceSparseProperties;

typedef struct {
    uint32_t apiVersion, driverVersion, vendorID, deviceID, deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    VkPhysicalDeviceLimits limits;
    VkPhysicalDeviceSparseProperties sparseProperties;
} VkPhysicalDeviceProperties;

typedef struct { uint32_t sType; void *pNext; VkBool32 shaderBufferInt64Atomics; VkBool32 shaderSharedInt64Atomics; } VkPhysicalDeviceShaderAtomicInt64Features;
typedef struct {
    VkBool32 robustBufferAccess, fullDrawIndexUint32, imageCubeArray, independentBlend;
    VkBool32 geometryShader, tessellationShader, sampleRateShading, dualSrcBlend;
    VkBool32 logicOp, multiDrawIndirect, drawIndirectFirstInstance, depthClamp;
    VkBool32 depthBiasClamp, fillModeNonSolid, depthBounds, wideLines;
    VkBool32 largePoints, alphaToOne, multiViewport, samplerAnisotropy;
    VkBool32 textureCompressionETC2, textureCompressionASTC_LDR, textureCompressionBC, occlusionQueryPrecise;
    VkBool32 pipelineStatisticsQuery, vertexPipelineStoresAndAtomics, fragmentStoresAndAtomics, shaderTessellationAndGeometryPointSize;
    VkBool32 shaderImageGatherExtended, shaderStorageImageExtendedFormats, shaderStorageImageMultisample, shaderStorageImageReadWithoutFormat;
    VkBool32 shaderStorageImageWriteWithoutFormat, shaderUniformBufferArrayDynamicIndexing, shaderSampledImageArrayDynamicIndexing, shaderStorageBufferArrayDynamicIndexing;
    VkBool32 shaderStorageImageArrayDynamicIndexing, shaderClipDistance, shaderCullDistance, shaderFloat64;
    VkBool32 shaderInt64, shaderInt16, shaderResourceResidency, shaderResourceMinLod;
    VkBool32 sparseBinding, sparseResidencyBuffer, sparseResidencyImage2D, sparseResidencyImage3D;
    VkBool32 sparseResidency2Samples, sparseResidency4Samples, sparseResidency8Samples, sparseResidency16Samples;
    VkBool32 sparseResidencyAliased, variableMultisampleRate, inheritedQueries;
} VkPhysicalDeviceFeatures;
typedef struct { uint32_t sType; void *pNext; VkPhysicalDeviceFeatures features; } VkPhysicalDeviceFeatures2;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; uint32_t queueCount; const float *pQueuePriorities; } VkDeviceQueueCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueCreateInfoCount; const VkDeviceQueueCreateInfo *pQueueCreateInfos; uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames; uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames; const void *pEnabledFeatures; } VkDeviceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; VkDeviceSize size; VkFlags usage; uint32_t sharingMode; uint32_t queueFamilyIndexCount; const uint32_t *pQueueFamilyIndices; } VkBufferCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkDeviceSize allocationSize; uint32_t memoryTypeIndex; } VkMemoryAllocateInfo;
typedef struct { uint32_t sType; const void *pNext; VkDeviceMemory memory; VkDeviceSize offset; VkDeviceSize size; } VkMappedMemoryRange;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; size_t codeSize; const uint32_t *pCode; } VkShaderModuleCreateInfo;
typedef struct { uint32_t binding; uint32_t descriptorType; uint32_t descriptorCount; VkFlags stageFlags; const void *pImmutableSamplers; } VkDescriptorSetLayoutBinding;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t bindingCount; const VkDescriptorSetLayoutBinding *pBindings; } VkDescriptorSetLayoutCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t setLayoutCount; const VkDescriptorSetLayout *pSetLayouts; uint32_t pushConstantRangeCount; const void *pPushConstantRanges; } VkPipelineLayoutCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t stage; VkShaderModule module; const char *pName; const void *pSpecializationInfo; } VkPipelineShaderStageCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; VkPipelineShaderStageCreateInfo stage; VkPipelineLayout layout; VkPipeline basePipelineHandle; int32_t basePipelineIndex; } VkComputePipelineCreateInfo;
typedef struct { uint32_t type; uint32_t descriptorCount; } VkDescriptorPoolSize;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t maxSets; uint32_t poolSizeCount; const VkDescriptorPoolSize *pPoolSizes; } VkDescriptorPoolCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkDescriptorPool descriptorPool; uint32_t descriptorSetCount; const VkDescriptorSetLayout *pSetLayouts; } VkDescriptorSetAllocateInfo;
typedef struct { VkBuffer buffer; VkDeviceSize offset; VkDeviceSize range; } VkDescriptorBufferInfo;
typedef struct { uint32_t sType; const void *pNext; VkDescriptorSet dstSet; uint32_t dstBinding; uint32_t dstArrayElement; uint32_t descriptorCount; uint32_t descriptorType; const void *pImageInfo; const VkDescriptorBufferInfo *pBufferInfo; const void *pTexelBufferView; } VkWriteDescriptorSet;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; } VkCommandPoolCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkCommandPool commandPool; uint32_t level; uint32_t commandBufferCount; } VkCommandBufferAllocateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const void *pInheritanceInfo; } VkCommandBufferBeginInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; } VkFenceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t queryType; uint32_t queryCount; VkFlags pipelineStatistics; } VkQueryPoolCreateInfo;
typedef struct { uint32_t sType; const void *pNext; uint32_t waitSemaphoreCount; const VkSemaphore *pWaitSemaphores; const VkFlags *pWaitDstStageMask; uint32_t commandBufferCount; const VkCommandBuffer *pCommandBuffers; uint32_t signalSemaphoreCount; const VkSemaphore *pSignalSemaphores; } VkSubmitInfo;
typedef struct { VkDeviceSize srcOffset; VkDeviceSize dstOffset; VkDeviceSize size; } VkBufferCopy;
typedef struct { uint32_t sType; const void *pNext; VkFlags srcAccessMask; VkFlags dstAccessMask; } VkMemoryBarrier;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; size_t initialDataSize; const void *pInitialData; } VkPipelineCacheCreateInfo;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleTypes; } VkExternalMemoryBufferCreateInfo;
typedef struct { uint32_t sType; const void *pNext; uint32_t handleType; void *pHostPointer; } VkImportMemoryHostPointerInfoEXT;
typedef struct { uint32_t sType; void *pNext; uint32_t memoryTypeBits; } VkMemoryHostPointerPropertiesEXT;
typedef struct { uint32_t sType; void *pNext; VkDeviceSize minImportedHostPointerAlignment; } VkPhysicalDeviceExternalMemoryHostPropertiesEXT;
typedef struct { uint32_t sType; void *pNext; VkPhysicalDeviceProperties properties; } VkPhysicalDeviceProperties2;

/* ---- Function pointer types ---- */
typedef PFN_vkVoidFunction (VK_CALL *PFN_vkGetInstanceProcAddr)(VkInstance, const char *);
typedef PFN_vkVoidFunction (VK_CALL *PFN_vkGetDeviceProcAddr)(VkDevice, const char *);
typedef VkResult (VK_CALL *PFN_vkEnumerateInstanceExtensionProperties)(const char *, uint32_t *, VkExtensionProperties *);
typedef VkResult (VK_CALL *PFN_vkEnumerateDeviceExtensionProperties)(VkPhysicalDevice, const char *, uint32_t *, VkExtensionProperties *);
typedef VkResult (VK_CALL *PFN_vkCreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *);
typedef VkResult (VK_CALL *PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef void (VK_CALL *PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
typedef void (VK_CALL *PFN_vkGetPhysicalDeviceProperties2)(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);
typedef void (VK_CALL *PFN_vkGetPhysicalDeviceFeatures2)(VkPhysicalDevice, VkPhysicalDeviceFeatures2 *);
typedef void (VK_CALL *PFN_vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *);
typedef void (VK_CALL *PFN_vkGetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t *, VkQueueFamilyProperties *);
typedef VkResult (VK_CALL *PFN_vkCreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo *, const void *, VkDevice *);
typedef void (VK_CALL *PFN_vkDestroyDevice)(VkDevice, const void *);
typedef void (VK_CALL *PFN_vkGetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *);
typedef VkResult (VK_CALL *PFN_vkQueueSubmit)(VkQueue, uint32_t, const VkSubmitInfo *, VkFence);
typedef VkResult (VK_CALL *PFN_vkQueueWaitIdle)(VkQueue);
typedef VkResult (VK_CALL *PFN_vkDeviceWaitIdle)(VkDevice);
typedef VkResult (VK_CALL *PFN_vkCreateBuffer)(VkDevice, const VkBufferCreateInfo *, const void *, VkBuffer *);
typedef void (VK_CALL *PFN_vkDestroyBuffer)(VkDevice, VkBuffer, const void *);
typedef void (VK_CALL *PFN_vkGetBufferMemoryRequirements)(VkDevice, VkBuffer, VkMemoryRequirements *);
typedef VkResult (VK_CALL *PFN_vkAllocateMemory)(VkDevice, const VkMemoryAllocateInfo *, const void *, VkDeviceMemory *);
typedef void (VK_CALL *PFN_vkFreeMemory)(VkDevice, VkDeviceMemory, const void *);
typedef VkResult (VK_CALL *PFN_vkBindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
typedef VkResult (VK_CALL *PFN_vkMapMemory)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **);
typedef void (VK_CALL *PFN_vkUnmapMemory)(VkDevice, VkDeviceMemory);
typedef VkResult (VK_CALL *PFN_vkFlushMappedMemoryRanges)(VkDevice, uint32_t, const VkMappedMemoryRange *);
typedef VkResult (VK_CALL *PFN_vkInvalidateMappedMemoryRanges)(VkDevice, uint32_t, const VkMappedMemoryRange *);
typedef VkResult (VK_CALL *PFN_vkCreateShaderModule)(VkDevice, const VkShaderModuleCreateInfo *, const void *, VkShaderModule *);
typedef void (VK_CALL *PFN_vkDestroyShaderModule)(VkDevice, VkShaderModule, const void *);
typedef VkResult (VK_CALL *PFN_vkCreateDescriptorSetLayout)(VkDevice, const VkDescriptorSetLayoutCreateInfo *, const void *, VkDescriptorSetLayout *);
typedef void (VK_CALL *PFN_vkDestroyDescriptorSetLayout)(VkDevice, VkDescriptorSetLayout, const void *);
typedef VkResult (VK_CALL *PFN_vkCreatePipelineLayout)(VkDevice, const VkPipelineLayoutCreateInfo *, const void *, VkPipelineLayout *);
typedef void (VK_CALL *PFN_vkDestroyPipelineLayout)(VkDevice, VkPipelineLayout, const void *);
typedef VkResult (VK_CALL *PFN_vkCreatePipelineCache)(VkDevice, const VkPipelineCacheCreateInfo *, const void *, VkPipelineCache *);
typedef void (VK_CALL *PFN_vkDestroyPipelineCache)(VkDevice, VkPipelineCache, const void *);
typedef VkResult (VK_CALL *PFN_vkCreateComputePipelines)(VkDevice, VkPipelineCache, uint32_t, const VkComputePipelineCreateInfo *, const void *, VkPipeline *);
typedef void (VK_CALL *PFN_vkDestroyPipeline)(VkDevice, VkPipeline, const void *);
typedef VkResult (VK_CALL *PFN_vkCreateDescriptorPool)(VkDevice, const VkDescriptorPoolCreateInfo *, const void *, VkDescriptorPool *);
typedef void (VK_CALL *PFN_vkDestroyDescriptorPool)(VkDevice, VkDescriptorPool, const void *);
typedef VkResult (VK_CALL *PFN_vkResetDescriptorPool)(VkDevice, VkDescriptorPool, VkFlags);
typedef VkResult (VK_CALL *PFN_vkAllocateDescriptorSets)(VkDevice, const VkDescriptorSetAllocateInfo *, VkDescriptorSet *);
typedef void (VK_CALL *PFN_vkUpdateDescriptorSets)(VkDevice, uint32_t, const VkWriteDescriptorSet *, uint32_t, const void *);
typedef VkResult (VK_CALL *PFN_vkCreateCommandPool)(VkDevice, const VkCommandPoolCreateInfo *, const void *, VkCommandPool *);
typedef void (VK_CALL *PFN_vkDestroyCommandPool)(VkDevice, VkCommandPool, const void *);
typedef VkResult (VK_CALL *PFN_vkAllocateCommandBuffers)(VkDevice, const VkCommandBufferAllocateInfo *, VkCommandBuffer *);
typedef void (VK_CALL *PFN_vkFreeCommandBuffers)(VkDevice, VkCommandPool, uint32_t, const VkCommandBuffer *);
typedef VkResult (VK_CALL *PFN_vkResetCommandBuffer)(VkCommandBuffer, VkFlags);
typedef VkResult (VK_CALL *PFN_vkBeginCommandBuffer)(VkCommandBuffer, const VkCommandBufferBeginInfo *);
typedef VkResult (VK_CALL *PFN_vkEndCommandBuffer)(VkCommandBuffer);
typedef void (VK_CALL *PFN_vkCmdBindPipeline)(VkCommandBuffer, uint32_t, VkPipeline);
typedef void (VK_CALL *PFN_vkCmdBindDescriptorSets)(VkCommandBuffer, uint32_t, VkPipelineLayout, uint32_t, uint32_t, const VkDescriptorSet *, uint32_t, const uint32_t *);
typedef void (VK_CALL *PFN_vkCmdDispatch)(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
typedef void (VK_CALL *PFN_vkCmdCopyBuffer)(VkCommandBuffer, VkBuffer, VkBuffer, uint32_t, const VkBufferCopy *);
typedef void (VK_CALL *PFN_vkCmdFillBuffer)(VkCommandBuffer, VkBuffer, VkDeviceSize, VkDeviceSize, uint32_t);
typedef void (VK_CALL *PFN_vkCmdPipelineBarrier)(VkCommandBuffer, VkFlags, VkFlags, VkFlags, uint32_t, const VkMemoryBarrier *, uint32_t, const void *, uint32_t, const void *);
typedef void (VK_CALL *PFN_vkCmdResetQueryPool)(VkCommandBuffer, VkQueryPool, uint32_t, uint32_t);
typedef void (VK_CALL *PFN_vkCmdWriteTimestamp)(VkCommandBuffer, VkFlags, VkQueryPool, uint32_t);
typedef VkResult (VK_CALL *PFN_vkCreateFence)(VkDevice, const VkFenceCreateInfo *, const void *, VkFence *);
typedef void (VK_CALL *PFN_vkDestroyFence)(VkDevice, VkFence, const void *);
typedef VkResult (VK_CALL *PFN_vkResetFences)(VkDevice, uint32_t, const VkFence *);
typedef VkResult (VK_CALL *PFN_vkWaitForFences)(VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t);
typedef VkResult (VK_CALL *PFN_vkGetFenceStatus)(VkDevice, VkFence);
typedef VkResult (VK_CALL *PFN_vkCreateQueryPool)(VkDevice, const VkQueryPoolCreateInfo *, const void *, VkQueryPool *);
typedef void (VK_CALL *PFN_vkDestroyQueryPool)(VkDevice, VkQueryPool, const void *);
typedef VkResult (VK_CALL *PFN_vkGetQueryPoolResults)(VkDevice, VkQueryPool, uint32_t, uint32_t, size_t, void *, VkDeviceSize, VkFlags);
typedef VkResult (VK_CALL *PFN_vkGetMemoryHostPointerPropertiesEXT)(VkDevice, uint32_t, const void *, VkMemoryHostPointerPropertiesEXT *);

/* ---- Global loader state ---- */
#ifdef _WIN32
static INIT_ONCE g_vk_once = INIT_ONCE_STATIC_INIT;
#else
static pthread_once_t g_vk_once = PTHREAD_ONCE_INIT;
#endif
static int g_vk_ok = 0;
static vk_dl_t g_vk_lib = NULL;
static VkInstance g_vk_inst = NULL;
static uint32_t g_vk_pdev_count = 0;
static VkPhysicalDevice g_vk_pdevs[16];
static VkPhysicalDeviceProperties g_vk_props[16];
static VkPhysicalDeviceMemoryProperties g_vk_mprops[16];
static int g_vk_tier[16];
#if defined(_MSC_VER)
static __declspec(thread) char g_vk_err[512];
#elif defined(__TINYC__)
static char g_vk_err[512];
#else
static _Thread_local char g_vk_err[512];
#endif

static PFN_vkGetInstanceProcAddr g_vkGetInstanceProcAddr;
static PFN_vkGetDeviceProcAddr g_vkGetDeviceProcAddr;
static PFN_vkEnumerateInstanceExtensionProperties g_vkEnumInstExts;
static PFN_vkEnumerateDeviceExtensionProperties g_vkEnumDevExts;
static PFN_vkCreateInstance g_vkCreateInstance;
static PFN_vkEnumeratePhysicalDevices g_vkEnumPhysicalDevices;
static PFN_vkGetPhysicalDeviceProperties g_vkGetPhysicalDeviceProperties;
static PFN_vkGetPhysicalDeviceProperties2 g_vkGetPhysicalDeviceProperties2;
static PFN_vkGetPhysicalDeviceFeatures2 g_vkGetPhysicalDeviceFeatures2;
static PFN_vkGetPhysicalDeviceMemoryProperties g_vkGetPhysicalDeviceMemoryProperties;
static PFN_vkGetPhysicalDeviceQueueFamilyProperties g_vkGetPhysicalDeviceQueueFamilyProperties;
static PFN_vkCreateDevice g_vkCreateDevice;
#ifdef _WIN32
static volatile LONG64 g_vk_default_timeout_ns = 1500000000LL; /* 1500 ms bounded TDR default */
static uint64_t gvk_load_timeout_ns(void) { return (uint64_t)InterlockedCompareExchange64(&g_vk_default_timeout_ns, 0, 0); }
static void gvk_store_timeout_ns(uint64_t v) { InterlockedExchange64(&g_vk_default_timeout_ns, (LONG64)v); }
#else
static uint64_t g_vk_default_timeout_ns = 1500000000ULL;
static uint64_t gvk_load_timeout_ns(void) { return __atomic_load_n(&g_vk_default_timeout_ns, __ATOMIC_ACQUIRE); }
static void gvk_store_timeout_ns(uint64_t v) { __atomic_store_n(&g_vk_default_timeout_ns, v, __ATOMIC_RELEASE); }
#endif

static void gvk_set_err(const char *msg) {
    if (!msg) msg = "unknown Vulkan error";
    snprintf(g_vk_err, sizeof(g_vk_err), "%s", msg);
}
static void gvk_set_res(const char *op, VkResult r) {
    snprintf(g_vk_err, sizeof(g_vk_err), "%s failed (VkResult=%d)", op, (int)r);
}

static int gvk_classify_tier(const VkPhysicalDeviceProperties *pp, const VkPhysicalDeviceMemoryProperties *mp) {
    int has_coh = 0, has_vis = 0;
    uint64_t vis_heap_max = 0;
    for (uint32_t i = 0; i < mp->memoryTypeCount && i < 32; i++) {
        uint32_t f = mp->memoryTypes[i].propertyFlags;
        uint32_t hi = mp->memoryTypes[i].heapIndex;
        uint64_t hsz = (hi < mp->memoryHeapCount && hi < 16) ? mp->memoryHeaps[hi].size : 0;
        if ((f & (VK_MEM_DEVICE_LOCAL_BIT | VK_MEM_HOST_VISIBLE_BIT)) ==
            (VK_MEM_DEVICE_LOCAL_BIT | VK_MEM_HOST_VISIBLE_BIT)) {
            has_vis = 1;
            if (hsz > vis_heap_max) vis_heap_max = hsz;
            if (f & VK_MEM_HOST_COHERENT_BIT) has_coh = 1;
        }
    }
    /* Discrete GPUs with small 256 MiB PCIe BAR are NOT UMA; treat integrated GPUs or
     * unified >=1 GiB single-heap devices as Unified. */
    int is_uma_hw = (pp->deviceType == VK_PDEV_INTEGRATED_GPU) ||
                    (pp->deviceType != VK_PDEV_DISCRETE_GPU && mp->memoryHeapCount == 1 && vis_heap_max >= (1ULL << 30));
    if (is_uma_hw && has_coh) return 2; /* UnifiedCoherent */
    if (is_uma_hw && has_vis) return 1; /* UnifiedZeroCopy */
    return 0;                           /* Discrete */
}

static int gvk_find_mem(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits,
                        uint32_t req_flags, uint32_t pref_flags) {
    int coh_fb = -1;
    int fallback = -1;
    for (uint32_t i = 0; i < mp->memoryTypeCount && i < 32; i++) {
        if (!(type_bits & (1u << i))) continue;
        uint32_t f = mp->memoryTypes[i].propertyFlags;
        if ((f & req_flags) != req_flags) continue;
        if ((f & pref_flags) == pref_flags) return (int)i;
        if ((pref_flags & VK_MEM_HOST_COHERENT_BIT) && (f & VK_MEM_HOST_COHERENT_BIT) && coh_fb < 0)
            coh_fb = (int)i;
        if (fallback < 0) fallback = (int)i;
    }
    return coh_fb >= 0 ? coh_fb : fallback;
}

static int g_vk_inst_vk11 = 0;

static void gvk_init_impl(void) {
#ifdef _WIN32
    g_vk_lib = vk_dl_open("vulkan-1.dll");
#elif defined(__APPLE__)
    g_vk_lib = vk_dl_open("libMoltenVK.dylib");
    if (!g_vk_lib) g_vk_lib = vk_dl_open("libvulkan.1.dylib");
#else
    g_vk_lib = vk_dl_open("libvulkan.so.1");
    if (!g_vk_lib) g_vk_lib = vk_dl_open("libvulkan.so");
#endif
    if (!g_vk_lib) { gvk_set_err("Vulkan loader library not found"); return; }
    g_vkGetInstanceProcAddr = (PFN_vkGetInstanceProcAddr)vk_dl_sym(g_vk_lib, "vkGetInstanceProcAddr");
    if (!g_vkGetInstanceProcAddr) { gvk_set_err("vkGetInstanceProcAddr missing"); return; }
    g_vkCreateInstance = (PFN_vkCreateInstance)g_vkGetInstanceProcAddr(NULL, "vkCreateInstance");
    g_vkEnumInstExts = (PFN_vkEnumerateInstanceExtensionProperties)g_vkGetInstanceProcAddr(NULL, "vkEnumerateInstanceExtensionProperties");
    if (!g_vkCreateInstance) { gvk_set_err("vkCreateInstance missing"); return; }

    /* Optional portability enumeration extension (macOS MoltenVK). */
    const char *exts[1] = { "VK_KHR_portability_enumeration" };
    int has_port = 0;
    if (g_vkEnumInstExts) {
        uint32_t ec = 0;
        if (g_vkEnumInstExts(NULL, &ec, NULL) == VK_SUCCESS && ec > 0) {
            VkExtensionProperties *ep = (VkExtensionProperties *)malloc(sizeof(VkExtensionProperties) * ec);
            if (ep) {
                if (g_vkEnumInstExts(NULL, &ec, ep) == VK_SUCCESS) {
                    for (uint32_t i = 0; i < ec; i++) {
                        if (strcmp(ep[i].extensionName, exts[0]) == 0) { has_port = 1; break; }
                    }
                }
                free(ep);
            }
        }
    }

    VkApplicationInfo app;
    memset(&app, 0, sizeof(app));
    app.sType = VK_STYPE_APPLICATION_INFO;
    app.pApplicationName = "gfork";
    app.applicationVersion = 1;
    app.pEngineName = "gfork_vk_rt";
    app.engineVersion = 1;
    app.apiVersion = VK_MAKE_API_VERSION(0, 1, 1, 0);

    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = VK_STYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    if (has_port) {
        ici.flags = VK_INST_ENUMERATE_PORTABILITY_BIT;
        ici.enabledExtensionCount = 1;
        ici.ppEnabledExtensionNames = exts;
    }

    VkResult r = g_vkCreateInstance(&ici, NULL, &g_vk_inst);
    if (r == VK_SUCCESS) {
        g_vk_inst_vk11 = 1;
    } else {
        g_vk_inst_vk11 = 0;
        app.apiVersion = VK_MAKE_API_VERSION(0, 1, 0, 0);
        r = g_vkCreateInstance(&ici, NULL, &g_vk_inst);
    }
    if (r != VK_SUCCESS || !g_vk_inst) { gvk_set_res("vkCreateInstance", r); return; }

    g_vkEnumPhysicalDevices = (PFN_vkEnumeratePhysicalDevices)g_vkGetInstanceProcAddr(g_vk_inst, "vkEnumeratePhysicalDevices");
    g_vkEnumDevExts = (PFN_vkEnumerateDeviceExtensionProperties)g_vkGetInstanceProcAddr(g_vk_inst, "vkEnumerateDeviceExtensionProperties");
    g_vkGetPhysicalDeviceProperties = (PFN_vkGetPhysicalDeviceProperties)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceProperties");
    g_vkGetPhysicalDeviceProperties2 = (PFN_vkGetPhysicalDeviceProperties2)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceProperties2");
    if (!g_vkGetPhysicalDeviceProperties2)
        g_vkGetPhysicalDeviceProperties2 = (PFN_vkGetPhysicalDeviceProperties2)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceProperties2KHR");
    g_vkGetPhysicalDeviceFeatures2 = (PFN_vkGetPhysicalDeviceFeatures2)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceFeatures2");
    if (!g_vkGetPhysicalDeviceFeatures2)
        g_vkGetPhysicalDeviceFeatures2 = (PFN_vkGetPhysicalDeviceFeatures2)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceFeatures2KHR");
    g_vkGetPhysicalDeviceMemoryProperties = (PFN_vkGetPhysicalDeviceMemoryProperties)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceMemoryProperties");
    g_vkGetPhysicalDeviceQueueFamilyProperties = (PFN_vkGetPhysicalDeviceQueueFamilyProperties)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceQueueFamilyProperties");
    g_vkCreateDevice = (PFN_vkCreateDevice)g_vkGetInstanceProcAddr(g_vk_inst, "vkCreateDevice");
    g_vkGetDeviceProcAddr = (PFN_vkGetDeviceProcAddr)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetDeviceProcAddr");
    if (!g_vkEnumPhysicalDevices || !g_vkGetPhysicalDeviceProperties || !g_vkGetPhysicalDeviceMemoryProperties ||
        !g_vkGetPhysicalDeviceQueueFamilyProperties || !g_vkCreateDevice || !g_vkGetDeviceProcAddr) {
        gvk_set_err("Vulkan instance entrypoints incomplete");
        return;
    }

    uint32_t cnt = 0;
    VkResult er = g_vkEnumPhysicalDevices(g_vk_inst, &cnt, NULL);
    if ((er != VK_SUCCESS && er != VK_INCOMPLETE) || cnt == 0) {
        gvk_set_err("no Vulkan physical devices found");
        return;
    }
    if (cnt > 16) cnt = 16;
    er = g_vkEnumPhysicalDevices(g_vk_inst, &cnt, g_vk_pdevs);
    if (er != VK_SUCCESS && er != VK_INCOMPLETE) {
        gvk_set_res("vkEnumeratePhysicalDevices", er);
        return;
    }
    g_vk_pdev_count = cnt;
    for (uint32_t i = 0; i < cnt; i++) {
        memset(&g_vk_props[i], 0, sizeof(g_vk_props[i]));
        memset(&g_vk_mprops[i], 0, sizeof(g_vk_mprops[i]));
        g_vkGetPhysicalDeviceProperties(g_vk_pdevs[i], &g_vk_props[i]);
        g_vkGetPhysicalDeviceMemoryProperties(g_vk_pdevs[i], &g_vk_mprops[i]);
        g_vk_tier[i] = gvk_classify_tier(&g_vk_props[i], &g_vk_mprops[i]);
    }
    g_vk_ok = 1;
}

#ifdef _WIN32
static BOOL CALLBACK gvk_init_once_cb(PINIT_ONCE o, PVOID p, PVOID *ctx) {
    (void)o; (void)p; (void)ctx;
    gvk_init_impl();
    return TRUE;
}
static void gvk_ensure_init(void) {
    InitOnceExecuteOnce(&g_vk_once, gvk_init_once_cb, NULL, NULL);
}
#else
static void gvk_ensure_init(void) {
    pthread_once(&g_vk_once, gvk_init_impl);
}
#endif

/* ---- Device context & objects ---- */
#define GVK_PASS_POOL_SIZE 8
#define GVK_HAZ_CAP 128
#define GVK_VRAM_POOL_SLOTS 32
#define GVK_VRAM_POOL_MAX_BYTES (64ULL << 20)
#define GVK_DYN_UBO_RANGE 4096ULL
#define GVK_BIND_CACHE_SLOTS 2

typedef struct VkCtxObj VkCtxObj;
typedef struct VkBufObj {
    VkCtxObj *ctx;
    VkBuffer buf;
    VkDeviceMemory mem;
    uint64_t size;
    uint64_t alloc_cap;
    void *mapped;
    int is_coherent;
    int is_imported;
    int is_internal; /* owned by ctx itself (stage / pooled ubo), not counted in live_children */
    int pool_eligible;
    struct VkBufObj *next_retired;
} VkBufObj;

typedef struct VkPipeObj {
    VkCtxObj *ctx;
    uint64_t pipe_id;
    VkShaderModule mod;
    VkDescriptorSetLayout dsl[3];
    VkPipelineLayout layout;
    VkPipeline pipe;
    uint32_t num_ro, num_rw, num_ubo;
    uint32_t ubo_size;
    struct VkPipeObj *next_retired;
} VkPipeObj;

typedef struct VkBindCacheEntry {
    uint64_t pipe_id;
    uint32_t n_ro, n_rw;
    VkBuffer ro[16];
    VkBuffer rw[16];
    VkDescriptorSet set0;
    VkDescriptorSet set1;
    uint64_t lru;
} VkBindCacheEntry;

typedef struct VkPassObj {
    VkCtxObj *ctx;
    VkCommandBuffer cmd;
    VkFence fence;
    VkDescriptorPool dpool;
    VkQueryPool qpool;
    int has_ts;
    int ended;
    int submitted;
    int ndisp;
    int fill_dirty;
    int pooled;      /* 1 = belongs to ctx->pass_pool[pool_idx] */
    int in_use;      /* 1 = checked out to caller or in-flight */
    int pool_idx;
    double host_t0;
    VkBufObj *ubo_buf;
    uint64_t ubo_off;
    uint64_t ubo_cap;
    VkDescriptorSet ubo_dset;
    VkDescriptorSet empty_set2;
    /* Per-pass 2-slot (pipe, Set0, Set1) ping-pong bind cache (reset in pass_begin). */
    VkBindCacheEntry bind_cache[GVK_BIND_CACHE_SLOTS];
    uint64_t bind_clock;
    /* Automatic RAW / WAW / WAR hazard tracker across dispatches within a pass. */
    VkBuffer written[GVK_HAZ_CAP];
    uint32_t n_written;
    VkBuffer read[GVK_HAZ_CAP];
    uint32_t n_read;
    int haz_overflow;
    uint32_t barriers_emitted;
    struct VkPassObj *next_retired;
} VkPassObj;

typedef struct VkRetiredOneshot {
    VkCommandBuffer cmd;
    VkCommandPool pool;
    VkFence fence;
    VkBufObj *detached_stage;
    struct VkRetiredOneshot *next;
} VkRetiredOneshot;

struct VkCtxObj {
    int dev_idx;
    int tier;
    uint32_t qfam;
    uint32_t xfer_qfam;
    int has_dedicated_xfer;
    int has_atomic_int64;
    uint32_t ts_bits;
    float ts_period;
    uint64_t min_ubo_align;
    uint64_t min_host_ptr_align;
    int has_ext_host_mem;
    int has_timed_out;
    int closing;
    int live_children;
    int inflight_passes;
    uint64_t next_pipe_id;
#ifdef _WIN32
    SRWLOCK mu;
#else
    pthread_mutex_t mu;
#endif
    VkDevice dev;
    VkQueue queue;
    VkCommandPool cpool;
    VkCommandBuffer oneshot_cmd;
    VkFence oneshot_fence;
    VkQueue xfer_queue;
    VkCommandPool xfer_cpool;
    VkFence xfer_fence;
    VkCommandBuffer xfer_cmd;
    int xfer_inflight;
    int xfer_dirty;
    VkPipelineCache pcache;
    VkDescriptorSetLayout dyn_ubo_dsl;
    VkDescriptorSetLayout empty_dsl;
    VkPhysicalDeviceMemoryProperties mprops;
    /* Bounded 32-slot context-scoped VRAM sub-pool (64 MiB hard cap, guarded by mu). */
    VkBufObj *vram_pool[GVK_VRAM_POOL_SLOTS];
    uint64_t  vram_pool_lru[GVK_VRAM_POOL_SLOTS];
    uint64_t  vram_pool_bytes;
    uint64_t  vram_pool_clock;
    /* Reusable staging buffer (bounded 64 MiB cap) for Discrete transfers (guarded by mu). */
    VkBufObj *stage;
    /* GI-04/05: 2-slot double-buffered async D2H staging ring (0 vkAllocateMemory per frame). */
    VkBufObj *d2h_stages[2];
    int       d2h_in_use[2];
    /* Pooled reusable compute passes (0 vkAllocateMemory/vkCreateDescriptorPool per pass). */
    VkPassObj *pass_pool[GVK_PASS_POOL_SIZE];
    /* Retired lists drained cleanly in gvk_ctx_destroy_now after DeviceWaitIdle (0 VVL DestroyDevice leaks). */
    VkPassObj *retired_passes;
    VkBufObj *retired_bufs;
    VkPipeObj *retired_pipes;
    VkRetiredOneshot *retired_oneshots;
    /* Device function pointers. */
    PFN_vkDestroyDevice DestroyDevice;
    PFN_vkGetDeviceQueue GetDeviceQueue;
    PFN_vkQueueSubmit QueueSubmit;
    PFN_vkQueueWaitIdle QueueWaitIdle;
    PFN_vkDeviceWaitIdle DeviceWaitIdle;
    PFN_vkCreateBuffer CreateBuffer;
    PFN_vkDestroyBuffer DestroyBuffer;
    PFN_vkGetBufferMemoryRequirements GetBufferMemoryRequirements;
    PFN_vkAllocateMemory AllocateMemory;
    PFN_vkFreeMemory FreeMemory;
    PFN_vkBindBufferMemory BindBufferMemory;
    PFN_vkMapMemory MapMemory;
    PFN_vkUnmapMemory UnmapMemory;
    PFN_vkFlushMappedMemoryRanges FlushMappedMemoryRanges;
    PFN_vkInvalidateMappedMemoryRanges InvalidateMappedMemoryRanges;
    PFN_vkCreateShaderModule CreateShaderModule;
    PFN_vkDestroyShaderModule DestroyShaderModule;
    PFN_vkCreateDescriptorSetLayout CreateDescriptorSetLayout;
    PFN_vkDestroyDescriptorSetLayout DestroyDescriptorSetLayout;
    PFN_vkCreatePipelineLayout CreatePipelineLayout;
    PFN_vkDestroyPipelineLayout DestroyPipelineLayout;
    PFN_vkCreatePipelineCache CreatePipelineCache;
    PFN_vkDestroyPipelineCache DestroyPipelineCache;
    PFN_vkCreateComputePipelines CreateComputePipelines;
    PFN_vkDestroyPipeline DestroyPipeline;
    PFN_vkCreateDescriptorPool CreateDescriptorPool;
    PFN_vkDestroyDescriptorPool DestroyDescriptorPool;
    PFN_vkResetDescriptorPool ResetDescriptorPool;
    PFN_vkAllocateDescriptorSets AllocateDescriptorSets;
    PFN_vkUpdateDescriptorSets UpdateDescriptorSets;
    PFN_vkCreateCommandPool CreateCommandPool;
    PFN_vkDestroyCommandPool DestroyCommandPool;
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers;
    PFN_vkFreeCommandBuffers FreeCommandBuffers;
    PFN_vkResetCommandBuffer ResetCommandBuffer;
    PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer;
    PFN_vkCmdBindPipeline CmdBindPipeline;
    PFN_vkCmdBindDescriptorSets CmdBindDescriptorSets;
    PFN_vkCmdDispatch CmdDispatch;
    PFN_vkCmdCopyBuffer CmdCopyBuffer;
    PFN_vkCmdFillBuffer CmdFillBuffer;
    PFN_vkCmdPipelineBarrier CmdPipelineBarrier;
    PFN_vkCmdResetQueryPool CmdResetQueryPool;
    PFN_vkCmdWriteTimestamp CmdWriteTimestamp;
    PFN_vkCreateFence CreateFence;
    PFN_vkDestroyFence DestroyFence;
    PFN_vkResetFences ResetFences;
    PFN_vkWaitForFences WaitForFences;
    PFN_vkGetFenceStatus GetFenceStatus;
    PFN_vkCreateQueryPool CreateQueryPool;
    PFN_vkDestroyQueryPool DestroyQueryPool;
    PFN_vkGetQueryPoolResults GetQueryPoolResults;
    PFN_vkGetMemoryHostPointerPropertiesEXT GetMemoryHostPointerPropertiesEXT;
};

static void gvk_ctx_lock(VkCtxObj *c) {
#ifdef _WIN32
    AcquireSRWLockExclusive(&c->mu);
#else
    pthread_mutex_lock(&c->mu);
#endif
}
static void gvk_ctx_unlock(VkCtxObj *c) {
#ifdef _WIN32
    ReleaseSRWLockExclusive(&c->mu);
#else
    pthread_mutex_unlock(&c->mu);
#endif
}
static void gvk_ctx_destroy_now(VkCtxObj *c);
static void gvk_ctx_retain_child(VkCtxObj *c) {
    if (!c) return;
    gvk_ctx_lock(c);
    c->live_children++;
    gvk_ctx_unlock(c);
}
static void gvk_ctx_release_child(VkCtxObj *c) {
    if (!c) return;
    int do_destroy = 0;
    gvk_ctx_lock(c);
    if (c->live_children > 0) c->live_children--;
    if (c->closing && c->live_children == 0) do_destroy = 1;
    gvk_ctx_unlock(c);
    if (do_destroy) gvk_ctx_destroy_now(c);
}

#define LOAD_DEV(c, fn) do { (c)->fn = (PFN_vk##fn)g_vkGetDeviceProcAddr((c)->dev, "vk" #fn); if (!(c)->fn) { gvk_set_err("missing device fn vk" #fn); return 0; } } while (0)

static int gvk_load_dev_fns(VkCtxObj *c) {
    LOAD_DEV(c, DestroyDevice);
    LOAD_DEV(c, GetDeviceQueue);
    LOAD_DEV(c, QueueSubmit);
    LOAD_DEV(c, QueueWaitIdle);
    LOAD_DEV(c, DeviceWaitIdle);
    LOAD_DEV(c, CreateBuffer);
    LOAD_DEV(c, DestroyBuffer);
    LOAD_DEV(c, GetBufferMemoryRequirements);
    LOAD_DEV(c, AllocateMemory);
    LOAD_DEV(c, FreeMemory);
    LOAD_DEV(c, BindBufferMemory);
    LOAD_DEV(c, MapMemory);
    LOAD_DEV(c, UnmapMemory);
    LOAD_DEV(c, FlushMappedMemoryRanges);
    LOAD_DEV(c, InvalidateMappedMemoryRanges);
    LOAD_DEV(c, CreateShaderModule);
    LOAD_DEV(c, DestroyShaderModule);
    LOAD_DEV(c, CreateDescriptorSetLayout);
    LOAD_DEV(c, DestroyDescriptorSetLayout);
    LOAD_DEV(c, CreatePipelineLayout);
    LOAD_DEV(c, DestroyPipelineLayout);
    LOAD_DEV(c, CreatePipelineCache);
    LOAD_DEV(c, DestroyPipelineCache);
    LOAD_DEV(c, CreateComputePipelines);
    LOAD_DEV(c, DestroyPipeline);
    LOAD_DEV(c, CreateDescriptorPool);
    LOAD_DEV(c, DestroyDescriptorPool);
    LOAD_DEV(c, ResetDescriptorPool);
    LOAD_DEV(c, AllocateDescriptorSets);
    LOAD_DEV(c, UpdateDescriptorSets);
    LOAD_DEV(c, CreateCommandPool);
    LOAD_DEV(c, DestroyCommandPool);
    LOAD_DEV(c, AllocateCommandBuffers);
    LOAD_DEV(c, FreeCommandBuffers);
    LOAD_DEV(c, ResetCommandBuffer);
    LOAD_DEV(c, BeginCommandBuffer);
    LOAD_DEV(c, EndCommandBuffer);
    LOAD_DEV(c, CmdBindPipeline);
    LOAD_DEV(c, CmdBindDescriptorSets);
    LOAD_DEV(c, CmdDispatch);
    LOAD_DEV(c, CmdCopyBuffer);
    LOAD_DEV(c, CmdFillBuffer);
    LOAD_DEV(c, CmdPipelineBarrier);
    LOAD_DEV(c, CmdResetQueryPool);
    LOAD_DEV(c, CmdWriteTimestamp);
    LOAD_DEV(c, CreateFence);
    LOAD_DEV(c, DestroyFence);
    LOAD_DEV(c, ResetFences);
    LOAD_DEV(c, WaitForFences);
    LOAD_DEV(c, GetFenceStatus);
    LOAD_DEV(c, CreateQueryPool);
    LOAD_DEV(c, DestroyQueryPool);
    LOAD_DEV(c, GetQueryPoolResults);
    if (c->has_ext_host_mem) {
        c->GetMemoryHostPointerPropertiesEXT = (PFN_vkGetMemoryHostPointerPropertiesEXT)
            g_vkGetDeviceProcAddr(c->dev, "vkGetMemoryHostPointerPropertiesEXT");
        if (!c->GetMemoryHostPointerPropertiesEXT) c->has_ext_host_mem = 0;
    }
    return 1;
}

static VkBufObj *gvk_alloc_buf_ex(VkCtxObj *c, uint64_t nbytes, VkFlags usage,
                                  uint32_t req_flags, uint32_t pref_flags, int want_map, int is_internal) {
    if (!c) return NULL;
    if (nbytes < 4) nbytes = 4;
    VkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = VK_STYPE_BUFFER_CREATE_INFO;
    bci.size = nbytes;
    bci.usage = usage;
    uint32_t fams[2] = { c->qfam, c->xfer_qfam };
    if (c->has_dedicated_xfer && c->xfer_qfam != c->qfam) {
        bci.sharingMode = VK_SHARING_MODE_CONCURRENT;
        bci.queueFamilyIndexCount = 2;
        bci.pQueueFamilyIndices = fams;
    }
    VkBuffer buf = 0;
    VkResult r = c->CreateBuffer(c->dev, &bci, NULL, &buf);
    if (r != VK_SUCCESS) { gvk_set_res("vkCreateBuffer", r); return NULL; }
    VkMemoryRequirements mr;
    c->GetBufferMemoryRequirements(c->dev, buf, &mr);
    int mt = gvk_find_mem(&c->mprops, mr.memoryTypeBits, req_flags, pref_flags);
    if (mt < 0) { c->DestroyBuffer(c->dev, buf, NULL); gvk_set_err("no compatible Vulkan memory type"); return NULL; }

    VkMemoryAllocateInfo mai;
    memset(&mai, 0, sizeof(mai));
    mai.sType = VK_STYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = mr.size;
    mai.memoryTypeIndex = (uint32_t)mt;
    VkDeviceMemory mem = 0;
    r = c->AllocateMemory(c->dev, &mai, NULL, &mem);
    if (r != VK_SUCCESS) { c->DestroyBuffer(c->dev, buf, NULL); gvk_set_res("vkAllocateMemory", r); return NULL; }
    r = c->BindBufferMemory(c->dev, buf, mem, 0);
    if (r != VK_SUCCESS) { c->FreeMemory(c->dev, mem, NULL); c->DestroyBuffer(c->dev, buf, NULL); gvk_set_res("vkBindBufferMemory", r); return NULL; }

    void *mapped = NULL;
    if (want_map && (c->mprops.memoryTypes[mt].propertyFlags & VK_MEM_HOST_VISIBLE_BIT)) {
        r = c->MapMemory(c->dev, mem, 0, VK_WHOLE_SIZE, 0, &mapped);
        if (r != VK_SUCCESS) { c->FreeMemory(c->dev, mem, NULL); c->DestroyBuffer(c->dev, buf, NULL); gvk_set_res("vkMapMemory", r); return NULL; }
    }
    VkBufObj *o = (VkBufObj *)calloc(1, sizeof(VkBufObj));
    if (!o) {
        if (mapped) c->UnmapMemory(c->dev, mem);
        c->FreeMemory(c->dev, mem, NULL);
        c->DestroyBuffer(c->dev, buf, NULL);
        return NULL;
    }
    o->ctx = c;
    o->buf = buf;
    o->mem = mem;
    o->size = nbytes;
    o->alloc_cap = nbytes;
    o->mapped = mapped;
    o->is_coherent = (c->mprops.memoryTypes[mt].propertyFlags & VK_MEM_HOST_COHERENT_BIT) != 0;
    o->is_internal = is_internal;
    if (!is_internal) gvk_ctx_retain_child(c);
    return o;
}

static void gvk_destroy_buf_hw(VkBufObj *o) {
    if (!o) return;
    VkCtxObj *c = o->ctx;
    if (c && c->dev) {
        if (o->mapped && !o->is_imported) c->UnmapMemory(c->dev, o->mem);
        if (o->buf) c->DestroyBuffer(c->dev, o->buf, NULL);
        if (o->mem) c->FreeMemory(c->dev, o->mem, NULL);
    }
    free(o);
}

static int32_t gvk_xfer_sync_locked(VkCtxObj *c);

static void gvk_free_buf(VkBufObj *o) {
    if (!o) return;
    VkCtxObj *c = o->ctx;
    int was_internal = o->is_internal;
    if (c && !was_internal) {
        int defer_retire = 0;
        int pooled_now = 0;
        VkBufObj *evicted[GVK_VRAM_POOL_SLOTS];
        int nev = 0;
        gvk_ctx_lock(c);
        if (c->xfer_inflight) (void)gvk_xfer_sync_locked(c);
        if (c->has_timed_out) {
            o->next_retired = c->retired_bufs;
            c->retired_bufs = o;
            defer_retire = 1;
        } else if (!c->closing && c->inflight_passes == 0 && o->pool_eligible &&
                   !o->is_imported && o->alloc_cap > 0 && o->alloc_cap <= GVK_VRAM_POOL_MAX_BYTES) {
            /* Evict LRU pooled buffers until budget and a slot are available. */
            while (c->vram_pool_bytes + o->alloc_cap > GVK_VRAM_POOL_MAX_BYTES) {
                int vic = -1;
                for (int i = 0; i < GVK_VRAM_POOL_SLOTS; i++) {
                    if (c->vram_pool[i] && (vic < 0 || c->vram_pool_lru[i] < c->vram_pool_lru[vic])) vic = i;
                }
                if (vic < 0) break;
                evicted[nev++] = c->vram_pool[vic];
                c->vram_pool_bytes -= c->vram_pool[vic]->alloc_cap;
                c->vram_pool[vic] = NULL;
                c->vram_pool_lru[vic] = 0;
            }
            int slot = -1;
            for (int i = 0; i < GVK_VRAM_POOL_SLOTS; i++) {
                if (!c->vram_pool[i]) { slot = i; break; }
            }
            if (slot < 0) {
                int vic = -1;
                for (int i = 0; i < GVK_VRAM_POOL_SLOTS; i++) {
                    if (c->vram_pool[i] && (vic < 0 || c->vram_pool_lru[i] < c->vram_pool_lru[vic])) vic = i;
                }
                if (vic >= 0) {
                    evicted[nev++] = c->vram_pool[vic];
                    c->vram_pool_bytes -= c->vram_pool[vic]->alloc_cap;
                    c->vram_pool[vic] = NULL;
                    c->vram_pool_lru[vic] = 0;
                    slot = vic;
                }
            }
            if (slot >= 0 && c->vram_pool_bytes + o->alloc_cap <= GVK_VRAM_POOL_MAX_BYTES) {
                c->vram_pool[slot] = o;
                c->vram_pool_lru[slot] = ++c->vram_pool_clock;
                c->vram_pool_bytes += o->alloc_cap;
                pooled_now = 1;
            }
        }
        gvk_ctx_unlock(c);
        for (int i = 0; i < nev; i++) gvk_destroy_buf_hw(evicted[i]);
        if (!defer_retire && !pooled_now) gvk_destroy_buf_hw(o);
        gvk_ctx_release_child(c);
    } else {
        gvk_destroy_buf_hw(o);
    }
}

#define GVK_MAX_STAGE (64ULL << 20)

/* Caller MUST hold c->mu. */
static VkBufObj *gvk_ensure_stage_locked(VkCtxObj *c, uint64_t need) {
    if (need > GVK_MAX_STAGE) need = GVK_MAX_STAGE;
    if (c->stage && c->stage->size >= need) return c->stage;
    uint64_t cap = need < (1ULL << 20) ? (1ULL << 20) : need;
    if (c->stage) { gvk_destroy_buf_hw(c->stage); c->stage = NULL; }
    VkBufObj *nb = gvk_alloc_buf_ex(c, cap, VK_BUF_TRANSFER_SRC_BIT | VK_BUF_TRANSFER_DST_BIT,
                                    VK_MEM_HOST_VISIBLE_BIT | VK_MEM_HOST_COHERENT_BIT,
                                    VK_MEM_HOST_CACHED_BIT, 1, 1);
    if (!nb) return NULL;
    c->stage = nb;
    return nb;
}

/* Caller MUST hold c->mu. Reuses c->oneshot_cmd/oneshot_fence; retires both on timeout/device-lost. */
static int gvk_run_oneshot_locked(VkCtxObj *c, VkCommandBuffer cmd, int detach_stage_on_timeout) {
    int is_cached = (cmd == c->oneshot_cmd);
    VkResult r = c->EndCommandBuffer(cmd);
    if (r != VK_SUCCESS) {
        if (!is_cached) c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        gvk_set_res("vkEndCommandBuffer", r);
        return -1;
    }
    VkFence f = 0;
    if (is_cached && c->oneshot_fence) {
        f = c->oneshot_fence;
        r = c->ResetFences(c->dev, 1, &f);
        if (r != VK_SUCCESS) {
            c->DestroyFence(c->dev, f, NULL);
            c->oneshot_fence = 0;
            f = 0;
        }
    }
    if (!f) {
        VkFenceCreateInfo fci; memset(&fci, 0, sizeof(fci)); fci.sType = VK_STYPE_FENCE_CREATE_INFO;
        r = c->CreateFence(c->dev, &fci, NULL, &f);
        if (r != VK_SUCCESS) {
            if (!is_cached) c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
            gvk_set_res("vkCreateFence", r);
            return -1;
        }
        if (is_cached) c->oneshot_fence = f;
    }
    VkSubmitInfo si; memset(&si, 0, sizeof(si)); si.sType = VK_STYPE_SUBMIT_INFO;
    si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
    r = c->QueueSubmit(c->queue, 1, &si, f);
    if (r != VK_SUCCESS) {
        if (!is_cached) {
            c->DestroyFence(c->dev, f, NULL);
            c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        } else if (r == VK_ERROR_DEVICE_LOST) {
            c->oneshot_cmd = NULL;
            c->oneshot_fence = 0;
            VkRetiredOneshot *ro = (VkRetiredOneshot *)calloc(1, sizeof(VkRetiredOneshot));
            if (ro) {
                ro->cmd = cmd;
                ro->fence = f;
                if (detach_stage_on_timeout && c->stage) {
                    ro->detached_stage = c->stage;
                    c->stage = NULL;
                }
                ro->next = c->retired_oneshots;
                c->retired_oneshots = ro;
            }
        }
        if (r == VK_ERROR_DEVICE_LOST) c->has_timed_out = 1;
        gvk_set_res("vkQueueSubmit", r);
        return -1;
    }
    r = c->WaitForFences(c->dev, 1, &f, 1, gvk_load_timeout_ns());
    if (r == VK_SUCCESS) {
        if (!is_cached) {
            c->DestroyFence(c->dev, f, NULL);
            c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        }
        return 0;
    }
    /* Timeout or DeviceLost: detach cached cmd+fence+stage so in-flight handles are never reused mid-DMA! */
    c->has_timed_out = 1;
    if (is_cached) {
        c->oneshot_cmd = NULL;
        c->oneshot_fence = 0;
    }
    VkRetiredOneshot *ro = (VkRetiredOneshot *)calloc(1, sizeof(VkRetiredOneshot));
    if (ro) {
        ro->cmd = cmd;
        ro->fence = f;
        if (detach_stage_on_timeout && c->stage) {
            ro->detached_stage = c->stage;
            c->stage = NULL;
        }
        ro->next = c->retired_oneshots;
        c->retired_oneshots = ro;
    } else if (detach_stage_on_timeout && c->stage) {
        c->stage = NULL;
    }
    gvk_set_res("vkWaitForFences", r);
    return -1;
}

/* Caller MUST hold c->mu. Lazily creates and reuses c->oneshot_cmd. */
static VkCommandBuffer gvk_begin_oneshot_locked(VkCtxObj *c) {
    if (!c->oneshot_cmd) {
        VkCommandBufferAllocateInfo ai; memset(&ai, 0, sizeof(ai));
        ai.sType = VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool = c->cpool;
        ai.commandBufferCount = 1;
        if (c->AllocateCommandBuffers(c->dev, &ai, &c->oneshot_cmd) != VK_SUCCESS) return NULL;
    } else {
        if (c->ResetCommandBuffer(c->oneshot_cmd, 0) != VK_SUCCESS) {
            c->FreeCommandBuffers(c->dev, c->cpool, 1, &c->oneshot_cmd);
            c->oneshot_cmd = NULL;
            return NULL;
        }
    }
    VkCommandBufferBeginInfo bi; memset(&bi, 0, sizeof(bi));
    bi.sType = VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_CMD_BUF_ONE_TIME_SUBMIT_BIT;
    if (c->BeginCommandBuffer(c->oneshot_cmd, &bi) != VK_SUCCESS) {
        return NULL;
    }
    return c->oneshot_cmd;
}

static void gvk_uma_sync_inflight(VkCtxObj *c) {
    gvk_ctx_lock(c);
    if (c->inflight_passes > 0) (void)c->QueueWaitIdle(c->queue);
    gvk_ctx_unlock(c);
}

/* ---- Exported Goose FFI functions ---- */
int64_t goose_vk_available(void) {
    gvk_ensure_init();
    return g_vk_ok ? (int64_t)g_vk_pdev_count : 0;
}

void goose_vk_last_error(gs_rref out) {
    size_t n = strlen(g_vk_err);
    if (n > 0) gs_bld_append(out, g_vk_err, (int64_t)n);
}

int64_t goose_vk_device_name(int32_t dev_idx, gs_rref out) {
    gvk_ensure_init();
    if (!g_vk_ok || dev_idx < 0 || (uint32_t)dev_idx >= g_vk_pdev_count) return 0;
    const char *nm = g_vk_props[dev_idx].deviceName;
    size_t n = strlen(nm);
    if (n > 0) gs_bld_append(out, nm, (int64_t)n);
    return (int64_t)n;
}

int32_t goose_vk_device_type(int32_t dev_idx) {
    gvk_ensure_init();
    if (!g_vk_ok || dev_idx < 0 || (uint32_t)dev_idx >= g_vk_pdev_count) return 0;
    return (int32_t)g_vk_props[dev_idx].deviceType;
}

int32_t goose_vk_device_memory_tier(int32_t dev_idx) {
    gvk_ensure_init();
    if (!g_vk_ok || dev_idx < 0 || (uint32_t)dev_idx >= g_vk_pdev_count) return 0;
    return g_vk_tier[dev_idx];
}

uint64_t goose_vk_ctx_open(int32_t dev_idx) {
    gvk_ensure_init();
    if (!g_vk_ok || dev_idx < 0 || (uint32_t)dev_idx >= g_vk_pdev_count) {
        gvk_set_err("invalid Vulkan device index");
        return 0;
    }
    VkPhysicalDevice pdev = g_vk_pdevs[dev_idx];
    uint32_t qcnt = 0;
    g_vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qcnt, NULL);
    if (qcnt == 0) { gvk_set_err("no queue families"); return 0; }
    if (qcnt > 32) qcnt = 32;
    VkQueueFamilyProperties qps[32];
    g_vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qcnt, qps);
    int qfam = -1, xfer_qfam = -1;
    for (uint32_t i = 0; i < qcnt; i++) {
        if (qps[i].queueFlags & VK_QUEUE_COMPUTE_BIT) {
            /* Prefer dedicated compute queue if present, otherwise first compute-capable. */
            if (!(qps[i].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { qfam = (int)i; break; }
            if (qfam < 0) qfam = (int)i;
        }
    }
    if (qfam < 0) { gvk_set_err("no compute queue family"); return 0; }
    for (uint32_t i = 0; i < qcnt; i++) {
        if ((int)i != qfam && (qps[i].queueFlags & VK_QUEUE_TRANSFER_BIT) &&
            !(qps[i].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT))) {
            xfer_qfam = (int)i;
            break;
        }
    }
    int has_dedicated_xfer = (xfer_qfam >= 0);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qcis[2];
    memset(qcis, 0, sizeof(qcis));
    qcis[0].sType = VK_STYPE_DEVICE_QUEUE_CREATE_INFO;
    qcis[0].queueFamilyIndex = (uint32_t)qfam;
    qcis[0].queueCount = 1;
    qcis[0].pQueuePriorities = &prio;
    uint32_t qci_cnt = 1;
    if (has_dedicated_xfer) {
        qcis[1].sType = VK_STYPE_DEVICE_QUEUE_CREATE_INFO;
        qcis[1].queueFamilyIndex = (uint32_t)xfer_qfam;
        qcis[1].queueCount = 1;
        qcis[1].pQueuePriorities = &prio;
        qci_cnt = 2;
    }

    /* Probe device extensions: VK_KHR_portability_subset, VK_EXT_external_memory_host, VK_KHR_shader_atomic_int64. */
    const char *dev_exts[4];
    uint32_t dev_ext_cnt = 0;
    int has_ext_host_mem = 0;
    int has_atomic_int64 = 0;
    uint64_t min_host_align = 0;
    int is_vk11 = (g_vk_props[dev_idx].apiVersion >= VK_MAKE_API_VERSION(0, 1, 1, 0));
    if (g_vkEnumDevExts) {
        uint32_t ec = 0;
        if (g_vkEnumDevExts(pdev, NULL, &ec, NULL) == VK_SUCCESS && ec > 0) {
            VkExtensionProperties *ep = (VkExtensionProperties *)malloc(sizeof(VkExtensionProperties) * ec);
            if (ep) {
                if (g_vkEnumDevExts(pdev, NULL, &ec, ep) == VK_SUCCESS) {
                    for (uint32_t i = 0; i < ec && dev_ext_cnt < 4; i++) {
                        if (strcmp(ep[i].extensionName, "VK_KHR_portability_subset") == 0) {
                            dev_exts[dev_ext_cnt++] = "VK_KHR_portability_subset";
                        } else if (is_vk11 && g_vkGetPhysicalDeviceProperties2 &&
                                   strcmp(ep[i].extensionName, "VK_EXT_external_memory_host") == 0) {
                            VkPhysicalDeviceExternalMemoryHostPropertiesEXT eh;
                            memset(&eh, 0, sizeof(eh));
                            eh.sType = VK_STYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT;
                            VkPhysicalDeviceProperties2 p2;
                            memset(&p2, 0, sizeof(p2));
                            p2.sType = VK_STYPE_PHYSICAL_DEVICE_PROPERTIES_2;
                            p2.pNext = &eh;
                            g_vkGetPhysicalDeviceProperties2(pdev, &p2);
                            if (eh.minImportedHostPointerAlignment >= 4096 &&
                                (eh.minImportedHostPointerAlignment & (eh.minImportedHostPointerAlignment - 1)) == 0) {
                                dev_exts[dev_ext_cnt++] = "VK_EXT_external_memory_host";
                                has_ext_host_mem = 1;
                                min_host_align = eh.minImportedHostPointerAlignment;
                            }
                        } else if (g_vk_inst_vk11 && is_vk11 && g_vkGetPhysicalDeviceFeatures2 && !has_atomic_int64 &&
                                   strcmp(ep[i].extensionName, "VK_KHR_shader_atomic_int64") == 0) {
                            VkPhysicalDeviceShaderAtomicInt64Features sa64;
                            memset(&sa64, 0, sizeof(sa64));
                            sa64.sType = VK_STYPE_PHYSICAL_DEVICE_SHADER_ATOMIC_INT64_FEATURES;
                            VkPhysicalDeviceFeatures2 f2;
                            memset(&f2, 0, sizeof(f2));
                            f2.sType = VK_STYPE_PHYSICAL_DEVICE_FEATURES_2;
                            f2.pNext = &sa64;
                            g_vkGetPhysicalDeviceFeatures2(pdev, &f2);
                            if (f2.features.shaderInt64 && sa64.shaderBufferInt64Atomics) {
                                dev_exts[dev_ext_cnt++] = "VK_KHR_shader_atomic_int64";
                                has_atomic_int64 = 1;
                            }
                        }
                    }
                }
                free(ep);
            }
        }
    }

    VkPhysicalDeviceFeatures en_feats;
    memset(&en_feats, 0, sizeof(en_feats));
    VkPhysicalDeviceShaderAtomicInt64Features sa64_en;
    memset(&sa64_en, 0, sizeof(sa64_en));
    VkDeviceCreateInfo dci; memset(&dci, 0, sizeof(dci));
    dci.sType = VK_STYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = qci_cnt;
    dci.pQueueCreateInfos = qcis;
    if (has_atomic_int64) {
        en_feats.shaderInt64 = 1;
        sa64_en.sType = VK_STYPE_PHYSICAL_DEVICE_SHADER_ATOMIC_INT64_FEATURES;
        sa64_en.shaderBufferInt64Atomics = 1;
        dci.pEnabledFeatures = &en_feats;
        dci.pNext = &sa64_en;
    }
    if (dev_ext_cnt > 0) {
        dci.enabledExtensionCount = dev_ext_cnt;
        dci.ppEnabledExtensionNames = dev_exts;
    }

    VkDevice dev = NULL;
    VkResult r = g_vkCreateDevice(pdev, &dci, NULL, &dev);
    if (r != VK_SUCCESS || !dev) { gvk_set_res("vkCreateDevice", r); return 0; }

    VkCtxObj *c = (VkCtxObj *)calloc(1, sizeof(VkCtxObj));
    if (!c) {
        PFN_vkDestroyDevice dd = (PFN_vkDestroyDevice)g_vkGetDeviceProcAddr(dev, "vkDestroyDevice");
        if (dd) dd(dev, NULL);
        return 0;
    }
#ifdef _WIN32
    InitializeSRWLock(&c->mu);
#else
    pthread_mutex_init(&c->mu, NULL);
#endif
    c->dev_idx = dev_idx;
    c->tier = g_vk_tier[dev_idx];
    c->qfam = (uint32_t)qfam;
    c->xfer_qfam = has_dedicated_xfer ? (uint32_t)xfer_qfam : (uint32_t)qfam;
    c->has_dedicated_xfer = has_dedicated_xfer;
    c->has_atomic_int64 = has_atomic_int64;
    c->ts_bits = qps[qfam].timestampValidBits;
    c->ts_period = g_vk_props[dev_idx].limits.timestampPeriod;
    c->min_ubo_align = g_vk_props[dev_idx].limits.minUniformBufferOffsetAlignment;
    if (c->min_ubo_align < 16) c->min_ubo_align = 16;
    c->min_host_ptr_align = min_host_align;
    c->has_ext_host_mem = has_ext_host_mem;
    c->dev = dev;
    c->mprops = g_vk_mprops[dev_idx];
    if (!gvk_load_dev_fns(c)) {
        PFN_vkDestroyDevice dd = (PFN_vkDestroyDevice)g_vkGetDeviceProcAddr(dev, "vkDestroyDevice");
        if (dd) dd(dev, NULL);
#ifndef _WIN32
        pthread_mutex_destroy(&c->mu);
#endif
        free(c);
        return 0;
    }
    c->GetDeviceQueue(c->dev, c->qfam, 0, &c->queue);
    if (c->has_dedicated_xfer) c->GetDeviceQueue(c->dev, c->xfer_qfam, 0, &c->xfer_queue);
    else c->xfer_queue = c->queue;

    VkCommandPoolCreateInfo cpci; memset(&cpci, 0, sizeof(cpci));
    cpci.sType = VK_STYPE_COMMAND_POOL_CREATE_INFO;
    cpci.flags = VK_CMD_POOL_RESET_BIT;
    cpci.queueFamilyIndex = c->qfam;
    r = c->CreateCommandPool(c->dev, &cpci, NULL, &c->cpool);
    if (r != VK_SUCCESS) {
        c->DestroyDevice(c->dev, NULL);
#ifndef _WIN32
        pthread_mutex_destroy(&c->mu);
#endif
        free(c);
        gvk_set_res("vkCreateCommandPool", r);
        return 0;
    }
    if (c->has_dedicated_xfer) {
        VkCommandPoolCreateInfo xcpci; memset(&xcpci, 0, sizeof(xcpci));
        xcpci.sType = VK_STYPE_COMMAND_POOL_CREATE_INFO;
        xcpci.flags = VK_CMD_POOL_RESET_BIT;
        xcpci.queueFamilyIndex = c->xfer_qfam;
        if (c->CreateCommandPool(c->dev, &xcpci, NULL, &c->xfer_cpool) != VK_SUCCESS) {
            c->has_dedicated_xfer = 0;
            c->xfer_qfam = c->qfam;
            c->xfer_queue = c->queue;
            c->xfer_cpool = 0;
        }
    }
    VkFenceCreateInfo xfci; memset(&xfci, 0, sizeof(xfci));
    xfci.sType = VK_STYPE_FENCE_CREATE_INFO;
    (void)c->CreateFence(c->dev, &xfci, NULL, &c->xfer_fence);
    VkPipelineCacheCreateInfo pcci; memset(&pcci, 0, sizeof(pcci));
    pcci.sType = VK_STYPE_PIPELINE_CACHE_CREATE_INFO;
    (void)c->CreatePipelineCache(c->dev, &pcci, NULL, &c->pcache);
    /* Shared Set-2 descriptor set layouts: Dynamic UBO (binding 0) & Empty set. */
    VkDescriptorSetLayoutBinding ub; memset(&ub, 0, sizeof(ub));
    ub.binding = 0; ub.descriptorType = VK_DESC_UNIFORM_BUFFER_DYNAMIC;
    ub.descriptorCount = 1; ub.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    VkDescriptorSetLayoutCreateInfo udci; memset(&udci, 0, sizeof(udci));
    udci.sType = VK_STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    udci.bindingCount = 1; udci.pBindings = &ub;
    (void)c->CreateDescriptorSetLayout(c->dev, &udci, NULL, &c->dyn_ubo_dsl);
    VkDescriptorSetLayoutCreateInfo edci; memset(&edci, 0, sizeof(edci));
    edci.sType = VK_STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    (void)c->CreateDescriptorSetLayout(c->dev, &edci, NULL, &c->empty_dsl);
    return (uint64_t)(uintptr_t)c;
}

static void gvk_pass_destroy_hw(VkPassObj *p);
static void gvk_pipe_destroy_hw(VkPipeObj *p);

static void gvk_ctx_destroy_now(VkCtxObj *c) {
    if (!c) return;
    if (c->dev) {
        c->DeviceWaitIdle(c->dev);
        for (int i = 0; i < GVK_PASS_POOL_SIZE; i++) {
            if (c->pass_pool[i]) {
                gvk_pass_destroy_hw(c->pass_pool[i]);
                c->pass_pool[i] = NULL;
            }
        }
        for (int i = 0; i < GVK_VRAM_POOL_SLOTS; i++) {
            if (c->vram_pool[i]) {
                gvk_destroy_buf_hw(c->vram_pool[i]);
                c->vram_pool[i] = NULL;
                c->vram_pool_lru[i] = 0;
            }
        }
        c->vram_pool_bytes = 0;
        while (c->retired_passes) {
            VkPassObj *rp = c->retired_passes;
            c->retired_passes = rp->next_retired;
            gvk_pass_destroy_hw(rp);
        }
        while (c->retired_oneshots) {
            VkRetiredOneshot *ro = c->retired_oneshots;
            c->retired_oneshots = ro->next;
            if (ro->fence) c->DestroyFence(c->dev, ro->fence, NULL);
            if (ro->cmd) c->FreeCommandBuffers(c->dev, ro->pool ? ro->pool : c->cpool, 1, &ro->cmd);
            if (ro->detached_stage) gvk_destroy_buf_hw(ro->detached_stage);
            free(ro);
        }
        while (c->retired_pipes) {
            VkPipeObj *rk = c->retired_pipes;
            c->retired_pipes = rk->next_retired;
            gvk_pipe_destroy_hw(rk);
        }
        while (c->retired_bufs) {
            VkBufObj *rb = c->retired_bufs;
            c->retired_bufs = rb->next_retired;
            gvk_destroy_buf_hw(rb);
        }
        if (c->oneshot_cmd) {
            c->FreeCommandBuffers(c->dev, c->cpool, 1, &c->oneshot_cmd);
            c->oneshot_cmd = NULL;
        }
        if (c->oneshot_fence) { c->DestroyFence(c->dev, c->oneshot_fence, NULL); c->oneshot_fence = 0; }
        if (c->xfer_cmd) {
            VkCommandPool xp = c->xfer_cpool ? c->xfer_cpool : c->cpool;
            c->FreeCommandBuffers(c->dev, xp, 1, &c->xfer_cmd);
            c->xfer_cmd = NULL;
        }
        if (c->xfer_fence) { c->DestroyFence(c->dev, c->xfer_fence, NULL); c->xfer_fence = 0; }
        if (c->xfer_cpool) { c->DestroyCommandPool(c->dev, c->xfer_cpool, NULL); c->xfer_cpool = 0; }
        if (c->stage) { gvk_destroy_buf_hw(c->stage); c->stage = NULL; }
        for (int i = 0; i < 2; i++) {
            if (c->d2h_stages[i]) { gvk_destroy_buf_hw(c->d2h_stages[i]); c->d2h_stages[i] = NULL; }
            c->d2h_in_use[i] = 0;
        }
        if (c->dyn_ubo_dsl) { c->DestroyDescriptorSetLayout(c->dev, c->dyn_ubo_dsl, NULL); c->dyn_ubo_dsl = 0; }
        if (c->empty_dsl) { c->DestroyDescriptorSetLayout(c->dev, c->empty_dsl, NULL); c->empty_dsl = 0; }
        if (c->pcache) { c->DestroyPipelineCache(c->dev, c->pcache, NULL); c->pcache = 0; }
        if (c->cpool) { c->DestroyCommandPool(c->dev, c->cpool, NULL); c->cpool = 0; }
        c->DestroyDevice(c->dev, NULL);
        c->dev = NULL;
    }
#ifndef _WIN32
    pthread_mutex_destroy(&c->mu);
#endif
    free(c);
}

void goose_vk_ctx_close(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c) return;
    int do_destroy = 0;
    gvk_ctx_lock(c);
    c->closing = 1;
    if (c->dev) c->DeviceWaitIdle(c->dev);
    /* Drain idle pooled passes & 32-slot VRAM sub-pool under lock so concurrent release_child cannot UAF c->dev. */
    for (int i = 0; i < GVK_PASS_POOL_SIZE; i++) {
        if (c->pass_pool[i] && !c->pass_pool[i]->in_use) {
            gvk_pass_destroy_hw(c->pass_pool[i]);
            c->pass_pool[i] = NULL;
        }
    }
    for (int i = 0; i < GVK_VRAM_POOL_SLOTS; i++) {
        if (c->vram_pool[i]) {
            gvk_destroy_buf_hw(c->vram_pool[i]);
            c->vram_pool[i] = NULL;
            c->vram_pool_lru[i] = 0;
        }
    }
    c->vram_pool_bytes = 0;
    if (c->live_children == 0) do_destroy = 1;
    gvk_ctx_unlock(c);
    if (do_destroy) gvk_ctx_destroy_now(c);
}

void goose_vk_set_timeout_ms(int64_t ms) {
    if (ms <= 0) gvk_store_timeout_ns(1500000000ULL);
    else if (ms > 600000) gvk_store_timeout_ns(600000000000ULL);
    else gvk_store_timeout_ns((uint64_t)ms * 1000000ULL);
}

int32_t goose_vk_ctx_memory_tier(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    return c ? c->tier : 0;
}

int32_t goose_vk_ctx_sync(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c || !c->queue) return -1;
    gvk_ctx_lock(c);
    if (c->xfer_inflight && gvk_xfer_sync_locked(c) != 0) { gvk_ctx_unlock(c); return -1; }
    VkResult r = c->QueueWaitIdle(c->queue);
    gvk_ctx_unlock(c);
    if (r != VK_SUCCESS) { gvk_set_res("vkQueueWaitIdle", r); return -1; }
    return 0;
}

uint64_t goose_vk_alloc(uint64_t ctx_h, int64_t nbytes, int32_t shared) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c || nbytes < 0) return 0;
    uint64_t req_sz = nbytes > 0 ? (uint64_t)nbytes : 4ULL;
    if (req_sz > (~0ULL - 4095ULL)) return 0;
    uint64_t want_cap = (req_sz + 4095ULL) & ~4095ULL;
    VkFlags usage = VK_BUF_STORAGE_BUFFER_BIT | VK_BUF_TRANSFER_SRC_BIT | VK_BUF_TRANSFER_DST_BIT;
    uint32_t req = VK_MEM_DEVICE_LOCAL_BIT;
    uint32_t pref = 0;
    int want_map = 0;
    (void)shared;
    if (c->tier >= 1) {
        /* On UMA (UnifiedZeroCopy / UnifiedCoherent), allocate zero-copy DEVICE_LOCAL | HOST_VISIBLE
         * preferring HOST_CACHED | HOST_COHERENT (Intel UHD 630 memoryType 0x000f!). */
        req = VK_MEM_DEVICE_LOCAL_BIT | VK_MEM_HOST_VISIBLE_BIT;
        pref = VK_MEM_HOST_COHERENT_BIT | VK_MEM_HOST_CACHED_BIT;
        want_map = 1;
    }
    if (want_cap <= GVK_VRAM_POOL_MAX_BYTES) {
        gvk_ctx_lock(c);
        if (!c->closing && !c->has_timed_out) {
            int best = -1;
            for (int i = 0; i < GVK_VRAM_POOL_SLOTS; i++) {
                VkBufObj *pb = c->vram_pool[i];
                if (!pb) continue;
                int pb_mapped = (pb->mapped != NULL) ? 1 : 0;
                if (pb_mapped == want_map && pb->alloc_cap >= req_sz && pb->alloc_cap <= want_cap * 2ULL) {
                    if (best < 0 || pb->alloc_cap < c->vram_pool[best]->alloc_cap) best = i;
                }
            }
            if (best >= 0) {
                VkBufObj *hit = c->vram_pool[best];
                c->vram_pool[best] = NULL;
                c->vram_pool_lru[best] = 0;
                c->vram_pool_bytes -= hit->alloc_cap;
                hit->size = req_sz;
                c->live_children++;
                gvk_ctx_unlock(c);
                return (uint64_t)(uintptr_t)hit;
            }
        }
        gvk_ctx_unlock(c);
    }
    uint64_t alloc_sz = (want_cap <= GVK_VRAM_POOL_MAX_BYTES) ? want_cap : req_sz;
    VkBufObj *b = gvk_alloc_buf_ex(c, alloc_sz, usage, req, pref, want_map, 0);
    if (!b && want_map) {
        b = gvk_alloc_buf_ex(c, alloc_sz, usage, VK_MEM_DEVICE_LOCAL_BIT, 0, 0, 0);
    }
    if (b) {
        b->size = req_sz;
        b->pool_eligible = (want_cap <= GVK_VRAM_POOL_MAX_BYTES) ? 1 : 0;
    }
    return (uint64_t)(uintptr_t)b;
}

/* Zero-copy host page import via VK_EXT_external_memory_host (for Axiom A1 `GpuSharedRo<T>`). */
uint64_t goose_vk_import_host_ro(uint64_t ctx_h, uint64_t host_ptr, int64_t nbytes) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c || !c->has_ext_host_mem || !c->GetMemoryHostPointerPropertiesEXT ||
        !c->min_host_ptr_align || !host_ptr || nbytes <= 0)
        return 0;
    uint64_t align = c->min_host_ptr_align;
    if ((host_ptr & (align - 1ULL)) != 0) return 0;
    if ((uint64_t)nbytes > (~0ULL - (align - 1ULL))) return 0;
    uint64_t alloc_sz = ((uint64_t)nbytes + (align - 1ULL)) & ~(align - 1ULL);
    uint64_t os_pg = 4096ULL;
#ifndef _WIN32
    long spg = sysconf(_SC_PAGESIZE);
    if (spg > 4096) os_pg = (uint64_t)spg;
#endif
    if ((uint64_t)nbytes > (~0ULL - (os_pg - 1ULL))) return 0;
    uint64_t committed_sz = ((uint64_t)nbytes + (os_pg - 1ULL)) & ~(os_pg - 1ULL);
    if (alloc_sz > committed_sz) return 0;
    void *ptr = (void *)(uintptr_t)host_ptr;

    VkMemoryHostPointerPropertiesEXT hpp; memset(&hpp, 0, sizeof(hpp));
    hpp.sType = VK_STYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT;
    VkResult r = c->GetMemoryHostPointerPropertiesEXT(c->dev, VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT, ptr, &hpp);
    if (r != VK_SUCCESS || hpp.memoryTypeBits == 0) return 0;

    VkExternalMemoryBufferCreateInfo emb; memset(&emb, 0, sizeof(emb));
    emb.sType = VK_STYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO;
    emb.handleTypes = VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT;

    VkBufferCreateInfo bci; memset(&bci, 0, sizeof(bci));
    bci.sType = VK_STYPE_BUFFER_CREATE_INFO;
    bci.pNext = &emb;
    bci.size = alloc_sz;
    bci.usage = VK_BUF_STORAGE_BUFFER_BIT | VK_BUF_TRANSFER_SRC_BIT;
    VkBuffer buf = 0;
    r = c->CreateBuffer(c->dev, &bci, NULL, &buf);
    if (r != VK_SUCCESS) return 0;

    VkMemoryRequirements mr;
    c->GetBufferMemoryRequirements(c->dev, buf, &mr);
    uint32_t comb_bits = mr.memoryTypeBits & hpp.memoryTypeBits;
    int mt = gvk_find_mem(&c->mprops, comb_bits, VK_MEM_HOST_VISIBLE_BIT, VK_MEM_HOST_COHERENT_BIT);
    if (mt < 0) mt = gvk_find_mem(&c->mprops, comb_bits, 0, 0);
    if (mt < 0 || mr.size > alloc_sz) { c->DestroyBuffer(c->dev, buf, NULL); return 0; }

    VkImportMemoryHostPointerInfoEXT imp; memset(&imp, 0, sizeof(imp));
    imp.sType = VK_STYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT;
    imp.handleType = VK_EXT_MEM_HANDLE_HOST_ALLOC_BIT;
    imp.pHostPointer = ptr;

    VkMemoryAllocateInfo mai; memset(&mai, 0, sizeof(mai));
    mai.sType = VK_STYPE_MEMORY_ALLOCATE_INFO;
    mai.pNext = &imp;
    mai.allocationSize = alloc_sz;
    mai.memoryTypeIndex = (uint32_t)mt;
    VkDeviceMemory mem = 0;
    r = c->AllocateMemory(c->dev, &mai, NULL, &mem);
    if (r != VK_SUCCESS) { c->DestroyBuffer(c->dev, buf, NULL); return 0; }
    r = c->BindBufferMemory(c->dev, buf, mem, 0);
    if (r != VK_SUCCESS) { c->FreeMemory(c->dev, mem, NULL); c->DestroyBuffer(c->dev, buf, NULL); return 0; }

    VkBufObj *o = (VkBufObj *)calloc(1, sizeof(VkBufObj));
    if (!o) { c->FreeMemory(c->dev, mem, NULL); c->DestroyBuffer(c->dev, buf, NULL); return 0; }
    o->ctx = c;
    o->buf = buf;
    o->mem = mem;
    o->size = (uint64_t)nbytes;
    o->mapped = NULL;
    o->is_coherent = 1;
    o->is_imported = 1;
    gvk_ctx_retain_child(c);
    return (uint64_t)(uintptr_t)o;
}

void goose_vk_free(uint64_t buf_h) {
    gvk_free_buf((VkBufObj *)(uintptr_t)buf_h);
}

int32_t goose_vk_buf_is_mapped(uint64_t buf_h) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    return (b && b->mapped != NULL) ? 1 : 0;
}

int32_t goose_vk_host_invalidate(uint64_t buf_h) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!b || !b->mapped || b->is_coherent) return 0;
    VkMappedMemoryRange mr; memset(&mr, 0, sizeof(mr));
    mr.sType = VK_STYPE_MAPPED_MEMORY_RANGE;
    mr.memory = b->mem; mr.offset = 0; mr.size = VK_WHOLE_SIZE;
    VkResult r = b->ctx->InvalidateMappedMemoryRanges(b->ctx->dev, 1, &mr);
    if (r != VK_SUCCESS) { gvk_set_res("vkInvalidateMappedMemoryRanges", r); return -1; }
    return 0;
}

int32_t goose_vk_host_flush(uint64_t buf_h) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!b || !b->mapped || b->is_coherent) return 0;
    VkMappedMemoryRange mr; memset(&mr, 0, sizeof(mr));
    mr.sType = VK_STYPE_MAPPED_MEMORY_RANGE;
    mr.memory = b->mem; mr.offset = 0; mr.size = VK_WHOLE_SIZE;
    VkResult r = b->ctx->FlushMappedMemoryRanges(b->ctx->dev, 1, &mr);
    if (r != VK_SUCCESS) { gvk_set_res("vkFlushMappedMemoryRanges", r); return -1; }
    return 0;
}

int32_t goose_vk_memset_u32(uint64_t ctx_h, uint64_t buf_h, uint32_t val, int64_t count) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!c || !b || b->ctx != c || count < 0) return -1;
    if (count == 0) return 0;
    if ((uint64_t)count > b->size / 4ULL) return -1;
    uint64_t nbytes = (uint64_t)count * 4ULL;
    if (b->mapped) {
        gvk_uma_sync_inflight(c);
        uint32_t *p = (uint32_t *)b->mapped;
        for (int64_t i = 0; i < count; i++) p[i] = val;
        return goose_vk_host_flush(buf_h);
    }
    gvk_ctx_lock(c);
    if (c->xfer_inflight && gvk_xfer_sync_locked(c) != 0) { gvk_ctx_unlock(c); return -1; }
    VkCommandBuffer cmd = gvk_begin_oneshot_locked(c);
    if (!cmd) { gvk_ctx_unlock(c); return -1; }
    c->CmdFillBuffer(cmd, b->buf, 0, nbytes, val);
    VkMemoryBarrier mb; memset(&mb, 0, sizeof(mb));
    mb.sType = VK_STYPE_MEMORY_BARRIER;
    mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    mb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
    c->CmdPipelineBarrier(cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_COMPUTE_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
    int rc = gvk_run_oneshot_locked(c, cmd, 0);
    gvk_ctx_unlock(c);
    return rc;
}

static int32_t gvk_xfer_sync_locked(VkCtxObj *c);

int32_t goose_vk_upload_bytes(uint64_t ctx_h, uint64_t buf_h, int64_t off, gvk_sl_cu8 src) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!c || !b || b->ctx != c || off < 0 || src.len < 0) return -1;
    if (src.len == 0) return 0;
    if (!src.data) return -1;
    if ((uint64_t)off > b->size || (uint64_t)src.len > b->size - (uint64_t)off) return -1;
    if (b->mapped) {
        gvk_uma_sync_inflight(c);
        memcpy((uint8_t *)b->mapped + off, src.data, (size_t)src.len);
        return goose_vk_host_flush(buf_h);
    }
    uint64_t total = (uint64_t)src.len;
    gvk_ctx_lock(c);
    if (c->xfer_inflight && gvk_xfer_sync_locked(c) != 0) { gvk_ctx_unlock(c); return -1; }
    VkBufObj *st = gvk_ensure_stage_locked(c, total);
    if (!st) { gvk_ctx_unlock(c); return -1; }
    uint64_t done = 0;
    while (done < total) {
        uint64_t chunk = total - done;
        if (chunk > st->size) chunk = st->size;
        memcpy(st->mapped, src.data + done, (size_t)chunk);
        VkCommandBuffer cmd = gvk_begin_oneshot_locked(c);
        if (!cmd) { gvk_ctx_unlock(c); return -1; }
        VkBufferCopy reg = { 0, (uint64_t)off + done, chunk };
        c->CmdCopyBuffer(cmd, st->buf, b->buf, 1, &reg);
        VkMemoryBarrier mb; memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        c->CmdPipelineBarrier(cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_COMPUTE_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
        int rc = gvk_run_oneshot_locked(c, cmd, 1);
        if (rc != 0) { gvk_ctx_unlock(c); return rc; }
        done += chunk;
    }
    gvk_ctx_unlock(c);
    return 0;
}

int32_t goose_vk_ctx_has_atomic_int64(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    return (c && c->has_atomic_int64) ? 1 : 0;
}

int32_t goose_vk_ctx_has_transfer_queue(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    return (c && c->has_dedicated_xfer) ? 1 : 0;
}

static int32_t gvk_xfer_sync_locked(VkCtxObj *c) {
    if (!c || !c->xfer_inflight) return 0;
    VkResult r = c->WaitForFences(c->dev, 1, &c->xfer_fence, 1, gvk_load_timeout_ns());
    c->xfer_inflight = 0;
    VkCommandPool xp = c->xfer_cpool ? c->xfer_cpool : c->cpool;
    if (r == VK_SUCCESS) {
        (void)c->ResetFences(c->dev, 1, &c->xfer_fence);
        if (c->xfer_cmd) { c->FreeCommandBuffers(c->dev, xp, 1, &c->xfer_cmd); c->xfer_cmd = NULL; }
        return 0;
    }
    /* Timeout or DeviceLost: retire cmd, fence, and stage so nothing is reused or destroyed mid-DMA. */
    c->has_timed_out = 1;
    VkRetiredOneshot *ro = (VkRetiredOneshot *)calloc(1, sizeof(VkRetiredOneshot));
    if (ro) {
        ro->cmd = c->xfer_cmd;
        ro->pool = xp;
        ro->fence = c->xfer_fence;
        ro->detached_stage = c->stage;
        ro->next = c->retired_oneshots;
        c->retired_oneshots = ro;
    }
    c->xfer_cmd = NULL;
    c->xfer_fence = 0;
    c->stage = NULL;
    gvk_set_res("vkWaitForFences(xfer)", r);
    return -1;
}

int32_t goose_vk_xfer_sync(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c) return -1;
    gvk_ctx_lock(c);
    int32_t rc = gvk_xfer_sync_locked(c);
    gvk_ctx_unlock(c);
    return rc;
}

int32_t goose_vk_upload_bytes_async(uint64_t ctx_h, uint64_t buf_h, int64_t off, gvk_sl_cu8 src) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!c || !b || b->ctx != c || off < 0 || src.len < 0) return -1;
    if (src.len == 0) return 0;
    if (!src.data || (uint64_t)off > b->size || (uint64_t)src.len > b->size - (uint64_t)off) return -1;
    if (b->mapped) {
        gvk_uma_sync_inflight(c);
        memcpy((uint8_t *)b->mapped + off, src.data, (size_t)src.len);
        return goose_vk_host_flush(buf_h);
    }
    if ((uint64_t)src.len > (64ULL << 20))
        return goose_vk_upload_bytes(ctx_h, buf_h, off, src);
    gvk_ctx_lock(c);
    if (!c->xfer_fence || !c->xfer_queue) {
        gvk_ctx_unlock(c);
        return goose_vk_upload_bytes(ctx_h, buf_h, off, src);
    }
    if (gvk_xfer_sync_locked(c) != 0) { gvk_ctx_unlock(c); return -1; }
    if (!c->xfer_fence) {
        gvk_ctx_unlock(c);
        return goose_vk_upload_bytes(ctx_h, buf_h, off, src);
    }
    VkBufObj *st = gvk_ensure_stage_locked(c, (uint64_t)src.len);
    if (!st || st->size < (uint64_t)src.len) {
        gvk_ctx_unlock(c);
        return goose_vk_upload_bytes(ctx_h, buf_h, off, src);
    }
    memcpy(st->mapped, src.data, (size_t)src.len);
    VkCommandPool xp = c->xfer_cpool ? c->xfer_cpool : c->cpool;
    VkCommandBufferAllocateInfo ai; memset(&ai, 0, sizeof(ai));
    ai.sType = VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = xp;
    ai.commandBufferCount = 1;
    VkCommandBuffer cmd = NULL;
    if (c->AllocateCommandBuffers(c->dev, &ai, &cmd) != VK_SUCCESS) { gvk_ctx_unlock(c); return -1; }
    VkCommandBufferBeginInfo bi; memset(&bi, 0, sizeof(bi));
    bi.sType = VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_CMD_BUF_ONE_TIME_SUBMIT_BIT;
    if (c->BeginCommandBuffer(cmd, &bi) != VK_SUCCESS) {
        c->FreeCommandBuffers(c->dev, xp, 1, &cmd);
        gvk_ctx_unlock(c);
        return -1;
    }
    VkBufferCopy reg = { 0, (uint64_t)off, (uint64_t)src.len };
    c->CmdCopyBuffer(cmd, st->buf, b->buf, 1, &reg);
    if (c->EndCommandBuffer(cmd) != VK_SUCCESS) {
        c->FreeCommandBuffers(c->dev, xp, 1, &cmd);
        gvk_ctx_unlock(c);
        return -1;
    }
    VkSubmitInfo si; memset(&si, 0, sizeof(si));
    si.sType = VK_STYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    VkResult r = c->QueueSubmit(c->xfer_queue, 1, &si, c->xfer_fence);
    if (r != VK_SUCCESS) {
        if (r == VK_ERROR_DEVICE_LOST) {
            c->has_timed_out = 1;
            VkRetiredOneshot *ro = (VkRetiredOneshot *)calloc(1, sizeof(VkRetiredOneshot));
            if (ro) {
                ro->cmd = cmd;
                ro->pool = xp;
                ro->fence = c->xfer_fence;
                c->xfer_fence = 0;
                ro->detached_stage = c->stage;
                c->stage = NULL;
                ro->next = c->retired_oneshots;
                c->retired_oneshots = ro;
            }
        } else {
            c->FreeCommandBuffers(c->dev, xp, 1, &cmd);
        }
        gvk_ctx_unlock(c);
        gvk_set_res("vkQueueSubmit(xfer)", r);
        return -1;
    }
    c->xfer_cmd = cmd;
    c->xfer_inflight = 1;
    c->xfer_dirty = 1;
    gvk_ctx_unlock(c);
    return 0;
}

static int32_t gvk_download_raw(VkCtxObj *c, VkBufObj *b, int64_t off, void *dst, uint64_t nbytes) {
    if (!c || !b || b->ctx != c || off < 0) return -1;
    if (nbytes == 0) return 0;
    if (!dst) return -1;
    if ((uint64_t)off > b->size || nbytes > b->size - (uint64_t)off) return -1;
    if (b->mapped) {
        gvk_uma_sync_inflight(c);
        if (goose_vk_host_invalidate((uint64_t)(uintptr_t)b) != 0) return -1;
        memcpy(dst, (const uint8_t *)b->mapped + off, (size_t)nbytes);
        return 0;
    }
    gvk_ctx_lock(c);
    if (c->xfer_inflight && gvk_xfer_sync_locked(c) != 0) { gvk_ctx_unlock(c); return -1; }
    VkBufObj *st = gvk_ensure_stage_locked(c, nbytes);
    if (!st) { gvk_ctx_unlock(c); return -1; }
    uint64_t done = 0;
    while (done < nbytes) {
        uint64_t chunk = nbytes - done;
        if (chunk > st->size) chunk = st->size;
        VkCommandBuffer cmd = gvk_begin_oneshot_locked(c);
        if (!cmd) { gvk_ctx_unlock(c); return -1; }
        VkMemoryBarrier pre_mb; memset(&pre_mb, 0, sizeof(pre_mb));
        pre_mb.sType = VK_STYPE_MEMORY_BARRIER;
        pre_mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
        pre_mb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        c->CmdPipelineBarrier(cmd, VK_STAGE_COMPUTE_BIT | VK_STAGE_TRANSFER_BIT, VK_STAGE_TRANSFER_BIT,
                              0, 1, &pre_mb, 0, NULL, 0, NULL);
        VkBufferCopy reg = { (uint64_t)off + done, 0, chunk };
        c->CmdCopyBuffer(cmd, b->buf, st->buf, 1, &reg);
        VkMemoryBarrier post_mb; memset(&post_mb, 0, sizeof(post_mb));
        post_mb.sType = VK_STYPE_MEMORY_BARRIER;
        post_mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        post_mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        c->CmdPipelineBarrier(cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_HOST_BIT, 0, 1, &post_mb, 0, NULL, 0, NULL);
        int rc = gvk_run_oneshot_locked(c, cmd, 1);
        if (rc != 0) { gvk_ctx_unlock(c); return rc; }
        memcpy((uint8_t *)dst + done, st->mapped, (size_t)chunk);
        done += chunk;
    }
    gvk_ctx_unlock(c);
    return 0;
}

int32_t goose_vk_download_bytes(uint64_t ctx_h, uint64_t buf_h, int64_t off, gvk_sl_u8 dst) {
    if (dst.len < 0) return -1;
    return gvk_download_raw((VkCtxObj *)(uintptr_t)ctx_h, (VkBufObj *)(uintptr_t)buf_h, off, dst.data, (uint64_t)dst.len);
}

int32_t goose_vk_download_image(uint64_t ctx_h, uint64_t buf_h, int64_t nbytes, gs_rref out) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!c || !b || b->ctx != c || nbytes < 0) return -1;
    if (nbytes == 0) return 0;
    if ((uint64_t)nbytes > b->size) return -1;
    if (b->mapped) {
        gvk_uma_sync_inflight(c);
        if (goose_vk_host_invalidate(buf_h) != 0) return -1;
        gs_bld_append(out, b->mapped, nbytes);
        return 0;
    }
    uint64_t total = (uint64_t)nbytes;
    gvk_ctx_lock(c);
    VkBufObj *st = gvk_ensure_stage_locked(c, total);
    if (!st) { gvk_ctx_unlock(c); return -1; }
    uint64_t done = 0;
    while (done < total) {
        uint64_t chunk = total - done;
        if (chunk > st->size) chunk = st->size;
        VkCommandBuffer cmd = gvk_begin_oneshot_locked(c);
        if (!cmd) { gvk_ctx_unlock(c); return -1; }
        VkMemoryBarrier pre_mb; memset(&pre_mb, 0, sizeof(pre_mb));
        pre_mb.sType = VK_STYPE_MEMORY_BARRIER;
        pre_mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
        pre_mb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        c->CmdPipelineBarrier(cmd, VK_STAGE_COMPUTE_BIT | VK_STAGE_TRANSFER_BIT, VK_STAGE_TRANSFER_BIT,
                              0, 1, &pre_mb, 0, NULL, 0, NULL);
        VkBufferCopy reg = { done, 0, chunk };
        c->CmdCopyBuffer(cmd, b->buf, st->buf, 1, &reg);
        VkMemoryBarrier post_mb; memset(&post_mb, 0, sizeof(post_mb));
        post_mb.sType = VK_STYPE_MEMORY_BARRIER;
        post_mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        post_mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        c->CmdPipelineBarrier(cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_HOST_BIT, 0, 1, &post_mb, 0, NULL, 0, NULL);
        int rc = gvk_run_oneshot_locked(c, cmd, 1);
        if (rc != 0) { gvk_ctx_unlock(c); return rc; }
        gs_bld_append(out, st->mapped, (int64_t)chunk);
        done += chunk;
    }
    gvk_ctx_unlock(c);
    return 0;
}

int32_t goose_vk_download_f32(uint64_t ctx_h, uint64_t buf_h, gvk_sl_f32 dst) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!b || dst.len < 0 || (uint64_t)dst.len > b->size / 4ULL) return -1;
    return gvk_download_raw((VkCtxObj *)(uintptr_t)ctx_h, b, 0, dst.data, (uint64_t)dst.len * 4ULL);
}
int32_t goose_vk_download_u32(uint64_t ctx_h, uint64_t buf_h, gvk_sl_u32 dst) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!b || dst.len < 0 || (uint64_t)dst.len > b->size / 4ULL) return -1;
    return gvk_download_raw((VkCtxObj *)(uintptr_t)ctx_h, b, 0, dst.data, (uint64_t)dst.len * 4ULL);
}
int32_t goose_vk_download_i32(uint64_t ctx_h, uint64_t buf_h, gvk_sl_i32 dst) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!b || dst.len < 0 || (uint64_t)dst.len > b->size / 4ULL) return -1;
    return gvk_download_raw((VkCtxObj *)(uintptr_t)ctx_h, b, 0, dst.data, (uint64_t)dst.len * 4ULL);
}
int32_t goose_vk_download_u64(uint64_t ctx_h, uint64_t buf_h, gvk_sl_u64 dst) {
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!b || dst.len < 0 || (uint64_t)dst.len > b->size / 8ULL) return -1;
    return gvk_download_raw((VkCtxObj *)(uintptr_t)ctx_h, b, 0, dst.data, (uint64_t)dst.len * 8ULL);
}

/* GI-04/05: Non-blocking 2-slot double-buffered VkFence async D2H readback (symmetric with CUDA CUevent). */
typedef struct {
    VkCtxObj       *ctx;
    VkBufObj       *stage;
    VkBufObj       *uma_buf;
    VkCommandBuffer cmd;
    VkFence         fence;
    uint64_t        nbytes;
    int             slot_idx;
} VkAsyncD2h;

uint64_t goose_vk_dtoh_async(uint64_t ctx_h, uint64_t buf_h, int64_t nbytes) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!c || !b || b->ctx != c || nbytes <= 0 || (uint64_t)nbytes > b->size) return 0;
    VkAsyncD2h *req = (VkAsyncD2h *)calloc(1, sizeof(VkAsyncD2h));
    if (!req) return 0;
    req->ctx = c;
    req->nbytes = (uint64_t)nbytes;
    req->slot_idx = -1;
    gvk_ctx_lock(c);
    if (c->closing) {
        gvk_ctx_unlock(c);
        free(req);
        return 0;
    }
    c->live_children++;
    if (b->mapped) {
        gvk_ctx_unlock(c);
        req->uma_buf = b;
        return (uint64_t)(uintptr_t)req;
    }
    if (c->xfer_inflight && gvk_xfer_sync_locked(c) != 0) {
        gvk_ctx_unlock(c);
        gvk_ctx_release_child(c);
        free(req);
        return 0;
    }
    int slot = -1;
    for (int i = 0; i < 2; i++) {
        if (!c->d2h_in_use[i]) { slot = i; break; }
    }
    VkBufObj *st = NULL;
    if (slot >= 0) {
        if (c->d2h_stages[slot] && c->d2h_stages[slot]->size >= (uint64_t)nbytes) {
            st = c->d2h_stages[slot];
        } else {
            uint64_t cap = (uint64_t)nbytes < (65536ULL) ? 65536ULL : (uint64_t)nbytes;
            if (c->d2h_stages[slot]) { gvk_destroy_buf_hw(c->d2h_stages[slot]); c->d2h_stages[slot] = NULL; }
            st = gvk_alloc_buf_ex(c, cap, VK_BUF_TRANSFER_DST_BIT,
                                  VK_MEM_HOST_VISIBLE_BIT | VK_MEM_HOST_COHERENT_BIT,
                                  VK_MEM_HOST_CACHED_BIT, 1, 1);
            c->d2h_stages[slot] = st;
        }
        if (st) c->d2h_in_use[slot] = 1;
    } else {
        st = gvk_alloc_buf_ex(c, (uint64_t)nbytes, VK_BUF_TRANSFER_DST_BIT,
                              VK_MEM_HOST_VISIBLE_BIT | VK_MEM_HOST_COHERENT_BIT,
                              VK_MEM_HOST_CACHED_BIT, 1, 1);
    }
    if (!st) {
        gvk_ctx_unlock(c);
        gvk_ctx_release_child(c);
        free(req);
        return 0;
    }
    /* Async D2H MUST use its own dedicated command buffer (never c->oneshot_cmd, which is sync-only). */
    VkCommandBuffer cmd = NULL;
    {
        VkCommandBufferAllocateInfo ai; memset(&ai, 0, sizeof(ai));
        ai.sType = VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        ai.commandPool = c->cpool;
        ai.commandBufferCount = 1;
        if (c->AllocateCommandBuffers(c->dev, &ai, &cmd) == VK_SUCCESS) {
            VkCommandBufferBeginInfo bi; memset(&bi, 0, sizeof(bi));
            bi.sType = VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
            bi.flags = VK_CMD_BUF_ONE_TIME_SUBMIT_BIT;
            if (c->BeginCommandBuffer(cmd, &bi) != VK_SUCCESS) {
                c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
                cmd = NULL;
            }
        }
    }
    if (!cmd) {
        if (slot >= 0) c->d2h_in_use[slot] = 0;
        else gvk_destroy_buf_hw(st);
        gvk_ctx_unlock(c);
        gvk_ctx_release_child(c);
        free(req);
        return 0;
    }
    VkMemoryBarrier pre_mb; memset(&pre_mb, 0, sizeof(pre_mb));
    pre_mb.sType = VK_STYPE_MEMORY_BARRIER;
    pre_mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT;
    pre_mb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    c->CmdPipelineBarrier(cmd, VK_STAGE_COMPUTE_BIT | VK_STAGE_TRANSFER_BIT, VK_STAGE_TRANSFER_BIT,
                          0, 1, &pre_mb, 0, NULL, 0, NULL);
    VkBufferCopy reg = { 0, 0, (uint64_t)nbytes };
    c->CmdCopyBuffer(cmd, b->buf, st->buf, 1, &reg);
    VkMemoryBarrier post_mb; memset(&post_mb, 0, sizeof(post_mb));
    post_mb.sType = VK_STYPE_MEMORY_BARRIER;
    post_mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    post_mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    c->CmdPipelineBarrier(cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_HOST_BIT, 0, 1, &post_mb, 0, NULL, 0, NULL);
    VkResult r = c->EndCommandBuffer(cmd);
    VkFence f = 0;
    if (r == VK_SUCCESS) {
        VkFenceCreateInfo fci; memset(&fci, 0, sizeof(fci));
        fci.sType = VK_STYPE_FENCE_CREATE_INFO;
        r = c->CreateFence(c->dev, &fci, NULL, &f);
    }
    if (r == VK_SUCCESS) {
        VkSubmitInfo si; memset(&si, 0, sizeof(si));
        si.sType = VK_STYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmd;
        r = c->QueueSubmit(c->queue, 1, &si, f);
    }
    if (r != VK_SUCCESS) {
        if (r == VK_ERROR_DEVICE_LOST) {
            c->has_timed_out = 1;
            VkRetiredOneshot *ro = (VkRetiredOneshot *)calloc(1, sizeof(VkRetiredOneshot));
            if (ro) {
                ro->cmd = cmd;
                ro->fence = f;
                ro->detached_stage = st;
                ro->next = c->retired_oneshots;
                c->retired_oneshots = ro;
            }
            if (slot >= 0) {
                c->d2h_stages[slot] = NULL;
                c->d2h_in_use[slot] = 0;
            }
        } else {
            if (f) c->DestroyFence(c->dev, f, NULL);
            c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
            if (slot >= 0) c->d2h_in_use[slot] = 0;
            else gvk_destroy_buf_hw(st);
        }
        gvk_ctx_unlock(c);
        gvk_ctx_release_child(c);
        gvk_set_res("vkQueueSubmit(dtoh_async)", r);
        free(req);
        return 0;
    }
    gvk_ctx_unlock(c);
    req->stage = st;
    req->cmd = cmd;
    req->fence = f;
    req->slot_idx = slot;
    return (uint64_t)(uintptr_t)req;
}

static int32_t gvk_dtoh_await_common(uint64_t req_h, void *dst, gs_rref *img_out, uint64_t max_bytes) {
    if (!req_h) return -1;
    VkAsyncD2h *req = (VkAsyncD2h *)(uintptr_t)req_h;
    VkCtxObj *c = req->ctx;
    uint64_t nb = req->nbytes;
    if (req->uma_buf) {
        gvk_uma_sync_inflight(c);
        int32_t rc = goose_vk_host_invalidate((uint64_t)(uintptr_t)req->uma_buf);
        void *src_ptr = req->uma_buf->mapped;
        void *tmp_img = NULL;
        if (rc == 0) {
            if (img_out) {
                tmp_img = malloc((size_t)nb);
                if (tmp_img) memcpy(tmp_img, src_ptr, (size_t)nb);
                else rc = -1;
            } else if (dst && nb <= max_bytes) {
                memcpy(dst, src_ptr, (size_t)nb);
            } else {
                rc = -1;
            }
        }
        free(req);
        gvk_ctx_release_child(c);
        if (tmp_img) {
            gs_bld_append(*img_out, tmp_img, (int64_t)nb);
            free(tmp_img);
        }
        return rc;
    }
    VkResult r = c->WaitForFences(c->dev, 1, &req->fence, 1, gvk_load_timeout_ns());
    int32_t rc = 0;
    void *tmp_img = NULL;
    /* Copy out BEFORE taking c->mu: fence is signaled so stage is exclusively owned by req,
       avoiding mutex contention across multi-MB copies and keeping c->mu free of any longjmp. */
    if (r == VK_SUCCESS) {
        if (img_out) {
            tmp_img = malloc((size_t)nb);
            if (tmp_img) memcpy(tmp_img, req->stage->mapped, (size_t)nb);
            else rc = -1;
        } else if (dst && nb <= max_bytes) {
            memcpy(dst, req->stage->mapped, (size_t)nb);
        } else {
            rc = -1;
        }
    }
    gvk_ctx_lock(c);
    if (r == VK_SUCCESS) {
        c->DestroyFence(c->dev, req->fence, NULL);
        c->FreeCommandBuffers(c->dev, c->cpool, 1, &req->cmd);
        if (req->slot_idx >= 0) c->d2h_in_use[req->slot_idx] = 0;
        else gvk_destroy_buf_hw(req->stage);
    } else {
        c->has_timed_out = 1;
        VkRetiredOneshot *ro = (VkRetiredOneshot *)calloc(1, sizeof(VkRetiredOneshot));
        if (ro) {
            ro->cmd = req->cmd;
            ro->fence = req->fence;
            ro->detached_stage = req->stage;
            ro->next = c->retired_oneshots;
            c->retired_oneshots = ro;
        }
        if (req->slot_idx >= 0) {
            c->d2h_stages[req->slot_idx] = NULL;
            c->d2h_in_use[req->slot_idx] = 0;
        }
        gvk_set_res("vkWaitForFences(dtoh_async)", r);
        rc = -1;
    }
    gvk_ctx_unlock(c);
    free(req);
    gvk_ctx_release_child(c);
    if (tmp_img) {
        gs_bld_append(*img_out, tmp_img, (int64_t)nb);
        free(tmp_img);
    }
    return rc;
}

int32_t goose_vk_dtoh_await_image(uint64_t req_h, gs_rref out) {
    return gvk_dtoh_await_common(req_h, NULL, &out, 0);
}
int32_t goose_vk_dtoh_await_f32(uint64_t req_h, gvk_sl_f32 dst) {
    if (dst.len < 0) return gvk_dtoh_await_common(req_h, NULL, NULL, 0);
    return gvk_dtoh_await_common(req_h, dst.data, NULL, (uint64_t)dst.len * 4ULL);
}
int32_t goose_vk_dtoh_await_u32(uint64_t req_h, gvk_sl_u32 dst) {
    if (dst.len < 0) return gvk_dtoh_await_common(req_h, NULL, NULL, 0);
    return gvk_dtoh_await_common(req_h, dst.data, NULL, (uint64_t)dst.len * 4ULL);
}
int32_t goose_vk_dtoh_await_i32(uint64_t req_h, gvk_sl_i32 dst) {
    if (dst.len < 0) return gvk_dtoh_await_common(req_h, NULL, NULL, 0);
    return gvk_dtoh_await_common(req_h, dst.data, NULL, (uint64_t)dst.len * 4ULL);
}
int32_t goose_vk_dtoh_await_u64(uint64_t req_h, gvk_sl_u64 dst) {
    if (dst.len < 0) return gvk_dtoh_await_common(req_h, NULL, NULL, 0);
    return gvk_dtoh_await_common(req_h, dst.data, NULL, (uint64_t)dst.len * 8ULL);
}

/* ---- Compute pipeline from GSHD v1 SPIR-V blob ---- */
void goose_vk_pipe_destroy(uint64_t pipe_h);
uint64_t goose_vk_pipe_create(uint64_t ctx_h, gvk_sl_cu8 gshd) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c || !gshd.data || gshd.len < (int64_t)sizeof(gvk_gshd_hdr)) {
        gvk_set_err("invalid GSHD blob");
        return 0;
    }
    gvk_gshd_hdr h;
    memcpy(&h, gshd.data, sizeof(h));
    if (memcmp(h.magic, "GSHD", 4) != 0 || h.version != 1 || h.stage != 2) {
        gvk_set_err("GSHD header mismatch (expected compute v1)");
        return 0;
    }
    if (h.spirv_size == 0 || (h.spirv_size & 3u) != 0 ||
        (uint64_t)h.spirv_offset + (uint64_t)h.spirv_size > (uint64_t)gshd.len) {
        gvk_set_err("GSHD SPIR-V range invalid");
        return 0;
    }
    if ((uint64_t)h.num_storage_buffers_ro + (uint64_t)h.num_storage_buffers_rw > 64ULL ||
        h.num_uniform_buffers > 1u) {
        gvk_set_err("GSHD descriptor count exceeds vk_rt limit (max 64 SSBOs, 1 UBO)");
        return 0;
    }
    uint32_t ubo_sz = 0;
    if (h.num_uniform_buffers > 0) {
        if ((uint64_t)sizeof(h) + 4ULL > (uint64_t)gshd.len) { gvk_set_err("GSHD truncated ubo_size"); return 0; }
        memcpy(&ubo_sz, gshd.data + sizeof(h), 4);
    }

    uint32_t *spv = (uint32_t *)malloc(h.spirv_size);
    if (!spv) return 0;
    memcpy(spv, gshd.data + h.spirv_offset, h.spirv_size);

    VkShaderModuleCreateInfo smci; memset(&smci, 0, sizeof(smci));
    smci.sType = VK_STYPE_SHADER_MODULE_CREATE_INFO;
    smci.codeSize = h.spirv_size;
    smci.pCode = spv;
    VkShaderModule mod = 0;
    VkResult r = c->CreateShaderModule(c->dev, &smci, NULL, &mod);
    free(spv);
    if (r != VK_SUCCESS) { gvk_set_res("vkCreateShaderModule", r); return 0; }

    VkPipeObj *p = (VkPipeObj *)calloc(1, sizeof(VkPipeObj));
    if (!p) { c->DestroyShaderModule(c->dev, mod, NULL); return 0; }
    p->ctx = c; p->mod = mod;
    gvk_ctx_lock(c);
    p->pipe_id = ++c->next_pipe_id;
    c->live_children++;
    gvk_ctx_unlock(c);
    p->num_ro = h.num_storage_buffers_ro;
    p->num_rw = h.num_storage_buffers_rw;
    p->num_ubo = h.num_uniform_buffers;
    p->ubo_size = ubo_sz;

    /* Create Set 0 (RO SSBOs), Set 1 (RW SSBOs), Set 2 (Dynamic UBO). Empty sets are legal in Vulkan 1.0+. */
    uint32_t counts[3] = { p->num_ro, p->num_rw, p->num_ubo };
    uint32_t types[3]  = { VK_DESC_STORAGE_BUFFER, VK_DESC_STORAGE_BUFFER, VK_DESC_UNIFORM_BUFFER_DYNAMIC };
    for (int s = 0; s < 3; s++) {
        if (s == 2 && p->num_ubo == 1 && c->dyn_ubo_dsl) {
            p->dsl[2] = c->dyn_ubo_dsl;
            continue;
        }
        if (s == 2 && p->num_ubo == 0 && c->empty_dsl) {
            p->dsl[2] = c->empty_dsl;
            continue;
        }
        VkDescriptorSetLayoutBinding binds[64];
        uint32_t nb = counts[s];
        for (uint32_t b = 0; b < nb; b++) {
            memset(&binds[b], 0, sizeof(binds[b]));
            binds[b].binding = b;
            binds[b].descriptorType = types[s];
            binds[b].descriptorCount = 1;
            binds[b].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo dci; memset(&dci, 0, sizeof(dci));
        dci.sType = VK_STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        dci.bindingCount = nb;
        dci.pBindings = nb ? binds : NULL;
        r = c->CreateDescriptorSetLayout(c->dev, &dci, NULL, &p->dsl[s]);
        if (r != VK_SUCCESS) { gvk_set_res("vkCreateDescriptorSetLayout", r); goose_vk_pipe_destroy((uint64_t)(uintptr_t)p); return 0; }
    }

    VkPipelineLayoutCreateInfo plci; memset(&plci, 0, sizeof(plci));
    plci.sType = VK_STYPE_PIPELINE_LAYOUT_CREATE_INFO;
    plci.setLayoutCount = 3;
    plci.pSetLayouts = p->dsl;
    r = c->CreatePipelineLayout(c->dev, &plci, NULL, &p->layout);
    if (r != VK_SUCCESS) { gvk_set_res("vkCreatePipelineLayout", r); goose_vk_pipe_destroy((uint64_t)(uintptr_t)p); return 0; }

    VkComputePipelineCreateInfo cpci; memset(&cpci, 0, sizeof(cpci));
    cpci.sType = VK_STYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpci.stage.sType = VK_STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    cpci.stage.module = p->mod;
    cpci.stage.pName = "main";
    cpci.layout = p->layout;
    r = c->CreateComputePipelines(c->dev, c->pcache, 1, &cpci, NULL, &p->pipe);
    if (r != VK_SUCCESS) { gvk_set_res("vkCreateComputePipelines", r); goose_vk_pipe_destroy((uint64_t)(uintptr_t)p); return 0; }
    return (uint64_t)(uintptr_t)p;
}

static void gvk_pipe_destroy_hw(VkPipeObj *p) {
    if (!p) return;
    VkCtxObj *c = p->ctx;
    if (c && c->dev) {
        if (p->pipe) c->DestroyPipeline(c->dev, p->pipe, NULL);
        if (p->layout) c->DestroyPipelineLayout(c->dev, p->layout, NULL);
        for (int s = 0; s < 3; s++) {
            if (p->dsl[s] && p->dsl[s] != c->dyn_ubo_dsl && p->dsl[s] != c->empty_dsl)
                c->DestroyDescriptorSetLayout(c->dev, p->dsl[s], NULL);
        }
        if (p->mod) c->DestroyShaderModule(c->dev, p->mod, NULL);
    }
    free(p);
}

void goose_vk_pipe_destroy(uint64_t pipe_h) {
    VkPipeObj *p = (VkPipeObj *)(uintptr_t)pipe_h;
    if (!p) return;
    VkCtxObj *c = p->ctx;
    if (c) {
        int defer_retire = 0;
        gvk_ctx_lock(c);
        if (c->has_timed_out) {
            p->next_retired = c->retired_pipes;
            c->retired_pipes = p;
            defer_retire = 1;
        }
        gvk_ctx_unlock(c);
        if (!defer_retire) gvk_pipe_destroy_hw(p);
        gvk_ctx_release_child(c);
    } else {
        free(p);
    }
}

/* ---- Compute pass (VkPassSlot[8] pool + automatic RAW/WAW/WAR inference + bounded timeouts) ---- */
static void gvk_pass_destroy_hw(VkPassObj *p) {
    if (!p) return;
    VkCtxObj *c = p->ctx;
    if (c && c->dev) {
        if (p->fence) c->DestroyFence(c->dev, p->fence, NULL);
        if (p->qpool) c->DestroyQueryPool(c->dev, p->qpool, NULL);
        if (p->dpool) c->DestroyDescriptorPool(c->dev, p->dpool, NULL);
        if (p->cmd) c->FreeCommandBuffers(c->dev, c->cpool, 1, &p->cmd);
        if (p->ubo_buf) gvk_destroy_buf_hw(p->ubo_buf);
    }
    free(p);
}

/* Allocates HW resources for a pass; c->cpool alloc is locked under c->mu. */
static VkPassObj *gvk_pass_alloc_hw(VkCtxObj *c, int pooled, int pool_idx) {
    VkPassObj *p = (VkPassObj *)calloc(1, sizeof(VkPassObj));
    if (!p) return NULL;
    p->ctx = c;
    p->pooled = pooled;
    p->pool_idx = pool_idx;

    VkCommandBufferAllocateInfo ai; memset(&ai, 0, sizeof(ai));
    ai.sType = VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = c->cpool;
    ai.commandBufferCount = 1;
    gvk_ctx_lock(c);
    VkResult cr = c->AllocateCommandBuffers(c->dev, &ai, &p->cmd);
    gvk_ctx_unlock(c);
    if (cr != VK_SUCCESS) { gvk_pass_destroy_hw(p); return NULL; }

    VkFenceCreateInfo fci; memset(&fci, 0, sizeof(fci)); fci.sType = VK_STYPE_FENCE_CREATE_INFO;
    if (c->CreateFence(c->dev, &fci, NULL, &p->fence) != VK_SUCCESS) {
        gvk_ctx_lock(c); gvk_pass_destroy_hw(p); gvk_ctx_unlock(c); return NULL;
    }

    VkDescriptorPoolSize psizes[2] = {
        { VK_DESC_STORAGE_BUFFER, 4096 },
        { VK_DESC_UNIFORM_BUFFER_DYNAMIC, 512 }
    };
    VkDescriptorPoolCreateInfo dpci; memset(&dpci, 0, sizeof(dpci));
    dpci.sType = VK_STYPE_DESCRIPTOR_POOL_CREATE_INFO;
    dpci.maxSets = 1536;
    dpci.poolSizeCount = 2;
    dpci.pPoolSizes = psizes;
    if (c->CreateDescriptorPool(c->dev, &dpci, NULL, &p->dpool) != VK_SUCCESS) {
        gvk_ctx_lock(c); gvk_pass_destroy_hw(p); gvk_ctx_unlock(c); return NULL;
    }

    p->ubo_cap = 262144;
    /* Extra GVK_DYN_UBO_RANGE tail guarantees VUID-01971 (offset + dynamicOffset + range <= size). */
    p->ubo_buf = gvk_alloc_buf_ex(c, p->ubo_cap + GVK_DYN_UBO_RANGE, VK_BUF_UNIFORM_BUFFER_BIT,
                                  VK_MEM_HOST_VISIBLE_BIT | VK_MEM_HOST_COHERENT_BIT, 0, 1, 1);
    if (!p->ubo_buf) {
        gvk_ctx_lock(c); gvk_pass_destroy_hw(p); gvk_ctx_unlock(c); return NULL;
    }

    if (c->ts_bits > 0 && c->ts_period > 0.0f && c->ts_period < 1e6f) {
        VkQueryPoolCreateInfo qci; memset(&qci, 0, sizeof(qci));
        qci.sType = VK_STYPE_QUERY_POOL_CREATE_INFO;
        qci.queryType = VK_QUERY_TYPE_TIMESTAMP;
        qci.queryCount = 2;
        if (c->CreateQueryPool(c->dev, &qci, NULL, &p->qpool) == VK_SUCCESS) p->has_ts = 1;
    }
    return p;
}

static void gvk_pass_release(VkPassObj *p, int can_recycle) {
    if (!p) return;
    VkCtxObj *c = p->ctx;
    int was_submitted = p->submitted;
    p->submitted = 0;
    p->ended = 0;
    if (c) {
        int recycle_ok = 0;
        gvk_ctx_lock(c);
        if (was_submitted && c->inflight_passes > 0) c->inflight_passes--;
        if (p->pooled && can_recycle && !c->closing) {
            p->in_use = 0;
            recycle_ok = 1;
        } else {
            if (p->pooled && p->pool_idx >= 0 && p->pool_idx < GVK_PASS_POOL_SIZE &&
                c->pass_pool[p->pool_idx] == p) {
                c->pass_pool[p->pool_idx] = NULL;
            }
            if (!can_recycle) {
                /* Timed out / DeviceLost: move to retired list drained in gvk_ctx_destroy_now after DeviceWaitIdle! */
                c->has_timed_out = 1;
                p->next_retired = c->retired_passes;
                c->retired_passes = p;
            }
        }
        if (!recycle_ok && can_recycle) {
            /* Holding c->mu protects c->cpool during FreeCommandBuffers. */
            gvk_pass_destroy_hw(p);
        }
        gvk_ctx_unlock(c);
        gvk_ctx_release_child(c);
    } else {
        free(p);
    }
}

uint64_t goose_vk_pass_begin(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c) return 0;
    VkPassObj *p = NULL;
    int free_slot = -1;
    gvk_ctx_lock(c);
    if (c->closing) { gvk_ctx_unlock(c); return 0; }
    /* Retain child BEFORE unlocking so concurrent ctx_close can never free c underneath us! */
    c->live_children++;
    for (int i = 0; i < GVK_PASS_POOL_SIZE; i++) {
        if (c->pass_pool[i] && !c->pass_pool[i]->in_use) {
            p = c->pass_pool[i];
            p->in_use = 1;
            break;
        }
        if (!c->pass_pool[i] && free_slot < 0) free_slot = i;
    }
    if (p) {
        if (c->ResetFences(c->dev, 1, &p->fence) != VK_SUCCESS ||
            c->ResetDescriptorPool(c->dev, p->dpool, 0) != VK_SUCCESS ||
            c->ResetCommandBuffer(p->cmd, 0) != VK_SUCCESS) {
            if (p->pool_idx >= 0 && p->pool_idx < GVK_PASS_POOL_SIZE && c->pass_pool[p->pool_idx] == p)
                c->pass_pool[p->pool_idx] = NULL;
            gvk_pass_destroy_hw(p);
            p = NULL;
        }
    }
    gvk_ctx_unlock(c);

    if (!p) {
        int want_pool = (free_slot >= 0) ? 1 : 0;
        p = gvk_pass_alloc_hw(c, want_pool, free_slot);
        if (!p) { gvk_ctx_release_child(c); return 0; }
        p->in_use = 1;
        if (want_pool) {
            gvk_ctx_lock(c);
            if (!c->closing && !c->pass_pool[free_slot]) {
                c->pass_pool[free_slot] = p;
            } else {
                p->pooled = 0;
                p->pool_idx = -1;
            }
            gvk_ctx_unlock(c);
        }
    }
    p->ended = 0;
    p->submitted = 0;
    p->ndisp = 0;
    p->fill_dirty = 0;
    p->ubo_off = 0;
    p->ubo_dset = 0;
    p->empty_set2 = 0;
    memset(p->bind_cache, 0, sizeof(p->bind_cache));
    p->bind_clock = 0;
    p->n_written = 0;
    p->n_read = 0;
    p->haz_overflow = 0;
    p->barriers_emitted = 0;

    VkCommandBufferBeginInfo bi; memset(&bi, 0, sizeof(bi));
    bi.sType = VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_CMD_BUF_ONE_TIME_SUBMIT_BIT;
    gvk_ctx_lock(c);
    VkResult br = c->BeginCommandBuffer(p->cmd, &bi);
    if (br == VK_SUCCESS && p->has_ts) {
        c->CmdResetQueryPool(p->cmd, p->qpool, 0, 2);
        c->CmdWriteTimestamp(p->cmd, VK_STAGE_COMPUTE_BIT, p->qpool, 0);
    }
    gvk_ctx_unlock(c);
    if (br != VK_SUCCESS) { gvk_pass_release(p, 1); return 0; }
    return (uint64_t)(uintptr_t)p;
}

static int gvk_buf_in_list(const VkBuffer *arr, uint32_t n, VkBuffer b) {
    for (uint32_t i = 0; i < n; i++) if (arr[i] == b) return 1;
    return 0;
}
static void gvk_buf_add_list(VkBuffer *arr, uint32_t *n, int *ovf, VkBuffer b) {
    if (gvk_buf_in_list(arr, *n, b)) return;
    if (*n < GVK_HAZ_CAP) arr[(*n)++] = b;
    else *ovf = 1;
}

int32_t goose_vk_pass_fill_u32(uint64_t pass_h, uint64_t buf_h, uint32_t val, int64_t count) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!p || !b || p->submitted || p->ended || b->ctx != p->ctx || count < 0) return -1;
    if (count == 0) return 0;
    if ((uint64_t)count > b->size / 4ULL) return -1;
    VkCtxObj *c = p->ctx;
    gvk_ctx_lock(c);
    VkFlags src_stage = 0;
    VkFlags src_access = 0;
    int clear_compute = 0;
    if (p->ndisp > 0 && (p->haz_overflow ||
                         gvk_buf_in_list(p->written, p->n_written, b->buf) ||
                         gvk_buf_in_list(p->read, p->n_read, b->buf))) {
        src_stage |= VK_STAGE_COMPUTE_BIT;
        if (p->haz_overflow || gvk_buf_in_list(p->written, p->n_written, b->buf))
            src_access |= VK_ACCESS_SHADER_WRITE_BIT;
        clear_compute = 1;
    }
    if (p->fill_dirty) {
        src_stage |= VK_STAGE_TRANSFER_BIT;
        src_access |= VK_ACCESS_TRANSFER_WRITE_BIT;
    }
    if (src_stage) {
        if (src_access) {
            VkMemoryBarrier mb; memset(&mb, 0, sizeof(mb));
            mb.sType = VK_STYPE_MEMORY_BARRIER;
            mb.srcAccessMask = src_access;
            mb.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
            c->CmdPipelineBarrier(p->cmd, src_stage, VK_STAGE_TRANSFER_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
        } else {
            c->CmdPipelineBarrier(p->cmd, src_stage, VK_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 0, NULL);
        }
        if (clear_compute) {
            if (src_access & VK_ACCESS_SHADER_WRITE_BIT) {
                p->n_written = 0;
                p->haz_overflow = 0;
            }
            p->n_read = 0;
        }
        p->fill_dirty = 0;
        p->barriers_emitted++;
    }
    c->CmdFillBuffer(p->cmd, b->buf, 0, (uint64_t)count * 4ULL, val);
    p->fill_dirty = 1;
    gvk_ctx_unlock(c);
    return 0;
}

int32_t goose_vk_pass_dispatch(uint64_t pass_h, uint64_t pipe_h,
                               uint32_t gx, uint32_t gy, uint32_t gz,
                               gvk_sl_cu64 ro_bufs, gvk_sl_cu64 rw_bufs, gvk_sl_cu32 ubo_u32s) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    VkPipeObj *k = (VkPipeObj *)(uintptr_t)pipe_h;
    if (!p || !k || p->submitted || p->ended || k->ctx != p->ctx) return -1;
    if (ro_bufs.len < 0 || rw_bufs.len < 0 || ubo_u32s.len < 0 ||
        (uint64_t)ro_bufs.len != (uint64_t)k->num_ro || (uint64_t)rw_bufs.len != (uint64_t)k->num_rw ||
        (ro_bufs.len > 0 && !ro_bufs.data) || (rw_bufs.len > 0 && !rw_bufs.data) ||
        (ubo_u32s.len > 0 && !ubo_u32s.data) || (uint64_t)ubo_u32s.len > p->ubo_cap / 4ULL) {
        snprintf(g_vk_err, sizeof(g_vk_err), "vk dispatch args invalid (ro=%lld rw=%lld ubo=%lld, expected ro=%u rw=%u)",
                 (long long)ro_bufs.len, (long long)rw_bufs.len, (long long)ubo_u32s.len, k->num_ro, k->num_rw);
        return -1;
    }
    VkCtxObj *c = p->ctx;

    /* Validate ALL buffer handles and UBO ring capacity BEFORE mutating hazard state or recording commands! */
    for (uint32_t i = 0; i < k->num_ro; i++) {
        VkBufObj *b = (VkBufObj *)(uintptr_t)ro_bufs.data[i];
        if (!b || b->ctx != c) { gvk_set_err("invalid/cross-ctx RO buffer in vk dispatch"); return -1; }
    }
    for (uint32_t i = 0; i < k->num_rw; i++) {
        VkBufObj *b = (VkBufObj *)(uintptr_t)rw_bufs.data[i];
        if (!b || b->ctx != c) { gvk_set_err("invalid/cross-ctx RW buffer in vk dispatch"); return -1; }
    }
    uint64_t ubo_bytes = 0, alloc_sz = 0, ubo_off = 0;
    if (k->num_ubo > 0) {
        ubo_bytes = (uint64_t)ubo_u32s.len * 4ULL;
        alloc_sz = k->ubo_size > ubo_bytes ? k->ubo_size : ubo_bytes;
        if (alloc_sz < 16) alloc_sz = 16;
        uint64_t align = c->min_ubo_align;
        ubo_off = (p->ubo_off + align - 1) & ~(align - 1);
        if (ubo_off + alloc_sz > p->ubo_cap) { gvk_set_err("vk pass UBO ring overflow"); return -1; }
    }

    VkDescriptorSet sets[3] = { 0, 0, 0 };
    VkDescriptorBufferInfo binfos[65];
    VkWriteDescriptorSet writes[65];
    uint32_t nw = 0;

    /* Probe per-pass 2-slot (pipe_id, Set0, Set1) ping-pong bind cache. */
    int cache_hit = -1;
    int can_cache = (k->num_ro <= 16 && k->num_rw <= 16);
    if (can_cache) {
        for (int s = 0; s < GVK_BIND_CACHE_SLOTS; s++) {
            VkBindCacheEntry *ce = &p->bind_cache[s];
            if (ce->pipe_id != k->pipe_id || ce->n_ro != k->num_ro || ce->n_rw != k->num_rw) continue;
            int eq = 1;
            for (uint32_t i = 0; eq && i < k->num_ro; i++)
                if (ce->ro[i] != ((VkBufObj *)(uintptr_t)ro_bufs.data[i])->buf) eq = 0;
            for (uint32_t i = 0; eq && i < k->num_rw; i++)
                if (ce->rw[i] != ((VkBufObj *)(uintptr_t)rw_bufs.data[i])->buf) eq = 0;
            if (eq) { cache_hit = s; break; }
        }
    }
    if (cache_hit >= 0) {
        sets[0] = p->bind_cache[cache_hit].set0;
        sets[1] = p->bind_cache[cache_hit].set1;
        p->bind_cache[cache_hit].lru = ++p->bind_clock;
    } else {
        VkDescriptorSetAllocateInfo dsai; memset(&dsai, 0, sizeof(dsai));
        dsai.sType = VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        dsai.descriptorPool = p->dpool;
        dsai.descriptorSetCount = 2;
        dsai.pSetLayouts = k->dsl;
        VkResult r = c->AllocateDescriptorSets(c->dev, &dsai, sets);
        if (r != VK_SUCCESS) { gvk_set_res("vkAllocateDescriptorSets", r); return -1; }
        for (uint32_t i = 0; i < k->num_ro; i++) {
            VkBufObj *b = (VkBufObj *)(uintptr_t)ro_bufs.data[i];
            binfos[nw].buffer = b->buf; binfos[nw].offset = 0; binfos[nw].range = VK_WHOLE_SIZE;
            memset(&writes[nw], 0, sizeof(writes[nw]));
            writes[nw].sType = VK_STYPE_WRITE_DESCRIPTOR_SET;
            writes[nw].dstSet = sets[0]; writes[nw].dstBinding = i;
            writes[nw].descriptorCount = 1; writes[nw].descriptorType = VK_DESC_STORAGE_BUFFER;
            writes[nw].pBufferInfo = &binfos[nw];
            nw++;
        }
        for (uint32_t i = 0; i < k->num_rw; i++) {
            VkBufObj *b = (VkBufObj *)(uintptr_t)rw_bufs.data[i];
            binfos[nw].buffer = b->buf; binfos[nw].offset = 0; binfos[nw].range = VK_WHOLE_SIZE;
            memset(&writes[nw], 0, sizeof(writes[nw]));
            writes[nw].sType = VK_STYPE_WRITE_DESCRIPTOR_SET;
            writes[nw].dstSet = sets[1]; writes[nw].dstBinding = i;
            writes[nw].descriptorCount = 1; writes[nw].descriptorType = VK_DESC_STORAGE_BUFFER;
            writes[nw].pBufferInfo = &binfos[nw];
            nw++;
        }
    }

    /* Set 2: Dynamic UBO (allocated once per pass for alloc_sz <= GVK_DYN_UBO_RANGE) or cached empty set. */
    uint32_t dyn_off = 0;
    uint32_t dyn_cnt = 0;
    if (k->num_ubo > 0) {
        dyn_cnt = 1;
        if (k->num_ubo == 1 && alloc_sz <= GVK_DYN_UBO_RANGE && c->dyn_ubo_dsl && k->dsl[2] == c->dyn_ubo_dsl) {
            if (!p->ubo_dset) {
                VkDescriptorSetAllocateInfo uai; memset(&uai, 0, sizeof(uai));
                uai.sType = VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
                uai.descriptorPool = p->dpool;
                uai.descriptorSetCount = 1;
                uai.pSetLayouts = &c->dyn_ubo_dsl;
                VkResult r = c->AllocateDescriptorSets(c->dev, &uai, &p->ubo_dset);
                if (r != VK_SUCCESS) { gvk_set_res("vkAllocateDescriptorSets(ubo)", r); return -1; }
                binfos[nw].buffer = p->ubo_buf->buf; binfos[nw].offset = 0; binfos[nw].range = GVK_DYN_UBO_RANGE;
                memset(&writes[nw], 0, sizeof(writes[nw]));
                writes[nw].sType = VK_STYPE_WRITE_DESCRIPTOR_SET;
                writes[nw].dstSet = p->ubo_dset; writes[nw].dstBinding = 0;
                writes[nw].descriptorCount = 1; writes[nw].descriptorType = VK_DESC_UNIFORM_BUFFER_DYNAMIC;
                writes[nw].pBufferInfo = &binfos[nw];
                nw++;
            }
            sets[2] = p->ubo_dset;
            dyn_off = (uint32_t)ubo_off;
        } else {
            VkDescriptorSetAllocateInfo uai; memset(&uai, 0, sizeof(uai));
            uai.sType = VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
            uai.descriptorPool = p->dpool;
            uai.descriptorSetCount = 1;
            uai.pSetLayouts = &k->dsl[2];
            VkResult r = c->AllocateDescriptorSets(c->dev, &uai, &sets[2]);
            if (r != VK_SUCCESS) { gvk_set_res("vkAllocateDescriptorSets(ubo_big)", r); return -1; }
            binfos[nw].buffer = p->ubo_buf->buf; binfos[nw].offset = ubo_off; binfos[nw].range = alloc_sz;
            memset(&writes[nw], 0, sizeof(writes[nw]));
            writes[nw].sType = VK_STYPE_WRITE_DESCRIPTOR_SET;
            writes[nw].dstSet = sets[2]; writes[nw].dstBinding = 0;
            writes[nw].descriptorCount = 1; writes[nw].descriptorType = VK_DESC_UNIFORM_BUFFER_DYNAMIC;
            writes[nw].pBufferInfo = &binfos[nw];
            nw++;
            dyn_off = 0;
        }
        memset((uint8_t *)p->ubo_buf->mapped + ubo_off, 0, (size_t)alloc_sz);
        if (ubo_bytes > 0) memcpy((uint8_t *)p->ubo_buf->mapped + ubo_off, ubo_u32s.data, (size_t)ubo_bytes);
        p->ubo_off = ubo_off + alloc_sz;
    } else if (c->empty_dsl && k->dsl[2] == c->empty_dsl) {
        if (!p->empty_set2) {
            VkDescriptorSetAllocateInfo eai; memset(&eai, 0, sizeof(eai));
            eai.sType = VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
            eai.descriptorPool = p->dpool;
            eai.descriptorSetCount = 1;
            eai.pSetLayouts = &c->empty_dsl;
            VkResult r = c->AllocateDescriptorSets(c->dev, &eai, &p->empty_set2);
            if (r != VK_SUCCESS) { gvk_set_res("vkAllocateDescriptorSets(empty)", r); return -1; }
        }
        sets[2] = p->empty_set2;
    } else {
        VkDescriptorSetAllocateInfo eai; memset(&eai, 0, sizeof(eai));
        eai.sType = VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        eai.descriptorPool = p->dpool;
        eai.descriptorSetCount = 1;
        eai.pSetLayouts = &k->dsl[2];
        VkResult r = c->AllocateDescriptorSets(c->dev, &eai, &sets[2]);
        if (r != VK_SUCCESS) { gvk_set_res("vkAllocateDescriptorSets(s2)", r); return -1; }
    }

    /* Automatic RAW / WAW / WAR hazard inference: split memory barrier (RAW/WAW) vs pure-WAR execution barrier! */
    int need_mem_barrier = 0;
    int need_exec_barrier = 0;
    if (p->ndisp > 0) {
        if (p->haz_overflow) need_mem_barrier = 1;
        for (uint32_t i = 0; !need_mem_barrier && i < k->num_ro; i++) {
            VkBufObj *b = (VkBufObj *)(uintptr_t)ro_bufs.data[i];
            if (gvk_buf_in_list(p->written, p->n_written, b->buf)) need_mem_barrier = 1; /* RAW */
        }
        for (uint32_t i = 0; !need_mem_barrier && i < k->num_rw; i++) {
            VkBufObj *b = (VkBufObj *)(uintptr_t)rw_bufs.data[i];
            if (gvk_buf_in_list(p->written, p->n_written, b->buf)) need_mem_barrier = 1; /* WAW */
            else if (gvk_buf_in_list(p->read, p->n_read, b->buf)) need_exec_barrier = 1; /* pure WAR */
        }
    }

    if (nw > 0) c->UpdateDescriptorSets(c->dev, nw, writes, 0, NULL);
    /* Commit bind_cache entry ONLY after all descriptor allocations and updates succeeded! */
    if (cache_hit < 0 && can_cache) {
        int vic = (p->bind_cache[0].lru <= p->bind_cache[1].lru) ? 0 : 1;
        VkBindCacheEntry *ce = &p->bind_cache[vic];
        ce->pipe_id = k->pipe_id;
        ce->n_ro = k->num_ro;
        ce->n_rw = k->num_rw;
        for (uint32_t i = 0; i < k->num_ro; i++) ce->ro[i] = ((VkBufObj *)(uintptr_t)ro_bufs.data[i])->buf;
        for (uint32_t i = 0; i < k->num_rw; i++) ce->rw[i] = ((VkBufObj *)(uintptr_t)rw_bufs.data[i])->buf;
        ce->set0 = sets[0];
        ce->set1 = sets[1];
        ce->lru = ++p->bind_clock;
    }
    gvk_ctx_lock(c);
    if (need_mem_barrier) {
        VkMemoryBarrier mb; memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        c->CmdPipelineBarrier(p->cmd, VK_STAGE_COMPUTE_BIT, VK_STAGE_COMPUTE_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
        p->n_written = 0;
        p->n_read = 0;
        p->haz_overflow = 0;
        p->barriers_emitted++;
    } else if (need_exec_barrier) {
        /* Pure WAR: execution-only barrier (0 L2 write-flush); keep p->written intact for any later RAW! */
        c->CmdPipelineBarrier(p->cmd, VK_STAGE_COMPUTE_BIT, VK_STAGE_COMPUTE_BIT, 0, 0, NULL, 0, NULL, 0, NULL);
        p->n_read = 0;
        p->barriers_emitted++;
    }
    if (p->fill_dirty) {
        VkMemoryBarrier fmb; memset(&fmb, 0, sizeof(fmb));
        fmb.sType = VK_STYPE_MEMORY_BARRIER;
        fmb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        fmb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        c->CmdPipelineBarrier(p->cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_COMPUTE_BIT, 0, 1, &fmb, 0, NULL, 0, NULL);
        p->fill_dirty = 0;
        p->barriers_emitted++;
    }
    for (uint32_t i = 0; i < k->num_ro; i++)
        gvk_buf_add_list(p->read, &p->n_read, &p->haz_overflow, ((VkBufObj *)(uintptr_t)ro_bufs.data[i])->buf);
    for (uint32_t i = 0; i < k->num_rw; i++)
        gvk_buf_add_list(p->written, &p->n_written, &p->haz_overflow, ((VkBufObj *)(uintptr_t)rw_bufs.data[i])->buf);
    if (c->xfer_dirty) {
        VkMemoryBarrier xmb; memset(&xmb, 0, sizeof(xmb));
        xmb.sType = VK_STYPE_MEMORY_BARRIER;
        xmb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        xmb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        c->CmdPipelineBarrier(p->cmd, VK_STAGE_TRANSFER_BIT, VK_STAGE_COMPUTE_BIT, 0, 1, &xmb, 0, NULL, 0, NULL);
        c->xfer_dirty = 0;
    }
    c->CmdBindPipeline(p->cmd, VK_PIPELINE_BIND_COMPUTE, k->pipe);
    c->CmdBindDescriptorSets(p->cmd, VK_PIPELINE_BIND_COMPUTE, k->layout, 0, 3, sets, dyn_cnt, dyn_cnt ? &dyn_off : NULL);
    c->CmdDispatch(p->cmd, gx, gy, gz);
    gvk_ctx_unlock(c);
    p->ndisp++;
    return 0;
}

int32_t goose_vk_pass_barriers(uint64_t pass_h) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    return p ? (int32_t)p->barriers_emitted : 0;
}

int32_t goose_vk_pass_submit(uint64_t pass_h) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    if (!p || p->submitted) return -1;
    VkCtxObj *c = p->ctx;
    gvk_ctx_lock(c);
    if (c->xfer_inflight && gvk_xfer_sync_locked(c) != 0) { gvk_ctx_unlock(c); return -1; }
    if (!p->ended) {
        /* End-of-pass HOST visibility barrier is only needed on UMA (c->tier >= 1); Discrete readbacks use CmdCopyBuffer. */
        if (c->tier >= 1 && (p->ndisp > 0 || p->fill_dirty)) {
            VkMemoryBarrier hmb; memset(&hmb, 0, sizeof(hmb));
            hmb.sType = VK_STYPE_MEMORY_BARRIER;
            VkFlags src_stage = 0;
            if (p->ndisp > 0) { src_stage |= VK_STAGE_COMPUTE_BIT; hmb.srcAccessMask |= VK_ACCESS_SHADER_WRITE_BIT; }
            if (p->fill_dirty) { src_stage |= VK_STAGE_TRANSFER_BIT; hmb.srcAccessMask |= VK_ACCESS_TRANSFER_WRITE_BIT; }
            hmb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
            c->CmdPipelineBarrier(p->cmd, src_stage, VK_STAGE_HOST_BIT, 0, 1, &hmb, 0, NULL, 0, NULL);
        }
        p->fill_dirty = 0;
        if (p->has_ts) c->CmdWriteTimestamp(p->cmd, VK_STAGE_COMPUTE_BIT, p->qpool, 1);
        VkResult er = c->EndCommandBuffer(p->cmd);
        if (er != VK_SUCCESS) {
            gvk_ctx_unlock(c);
            gvk_set_res("vkEndCommandBuffer", er);
            return -1;
        }
        p->ended = 1;
    }
    p->host_t0 = vk_now_ms();
    VkSubmitInfo si; memset(&si, 0, sizeof(si));
    si.sType = VK_STYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &p->cmd;
    VkResult r = c->QueueSubmit(c->queue, 1, &si, p->fence);
    if (r != VK_SUCCESS) {
        if (r == VK_ERROR_DEVICE_LOST) c->has_timed_out = 1;
        gvk_ctx_unlock(c);
        gvk_set_res("vkQueueSubmit", r);
        return (r == VK_ERROR_DEVICE_LOST) ? -2 : -1;
    }
    p->submitted = 1;
    c->inflight_passes++;
    gvk_ctx_unlock(c);
    return 0;
}

int32_t goose_vk_pass_poll(uint64_t pass_h) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    if (!p || !p->submitted) return -1;
    VkResult r = p->ctx->GetFenceStatus(p->ctx->dev, p->fence);
    if (r == VK_SUCCESS) return 1;
    if (r == VK_NOT_READY) return 0;
    return -1;
}

/* Bounded-timeout await returning status: 0=Ok, 1=Timeout, 2=DeviceLost, -1=Error. */
int32_t goose_vk_pass_await_status(uint64_t pass_h, int64_t timeout_ms, gvk_sl_f32 out_ms) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    if (!p) return -1;
    VkCtxObj *c = p->ctx;
    if (!p->submitted) {
        int32_t sr = goose_vk_pass_submit(pass_h);
        if (sr != 0) {
            gvk_pass_release(p, sr == -2 ? 0 : 1);
            return sr == -2 ? 2 : -1;
        }
    }
    uint64_t tns;
    if (timeout_ms <= 0) tns = gvk_load_timeout_ns();
    else if (timeout_ms > 600000) tns = 600000000000ULL;
    else tns = (uint64_t)timeout_ms * 1000000ULL;
    VkResult r = c->WaitForFences(c->dev, 1, &p->fence, 1, tns);
    if (r != VK_SUCCESS) {
        gvk_set_res("vkWaitForFences", r);
        /* NEVER recycle slot unless WaitForFences == VK_SUCCESS! */
        gvk_pass_release(p, 0);
        if (r == VK_TIMEOUT) return 1;
        if (r == VK_ERROR_DEVICE_LOST) return 2;
        return -1;
    }
    double host_ms = vk_now_ms() - p->host_t0;
    float elapsed = host_ms >= 0.0 ? (float)host_ms : 0.0f;
    if (p->has_ts) {
        uint64_t ts[2] = { 0, 0 };
        if (c->GetQueryPoolResults(c->dev, p->qpool, 0, 2, sizeof(ts), ts, sizeof(uint64_t),
                                   VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT) == VK_SUCCESS) {
            uint64_t mask = (c->ts_bits >= 64u) ? ~0ULL : ((1ULL << c->ts_bits) - 1ULL);
            uint64_t delta = (ts[1] - ts[0]) & mask;
            double gpu_ms = (double)delta * (double)c->ts_period * 1e-6;
            if (gpu_ms >= 0.0 && gpu_ms < 600000.0) elapsed = (float)gpu_ms;
        }
    }
    if (out_ms.data && out_ms.len > 0) out_ms.data[0] = elapsed;
    gvk_pass_release(p, 1);
    return 0;
}

float goose_vk_pass_await(uint64_t pass_h) {
    float ms = -1.0f;
    gvk_sl_f32 sl = { &ms, 1 };
    int32_t st = goose_vk_pass_await_status(pass_h, 0, sl);
    return (st == 0) ? ms : -1.0f;
}

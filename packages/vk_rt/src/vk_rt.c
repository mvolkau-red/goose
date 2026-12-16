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
typedef HMODULE vk_dl_t;
static vk_dl_t vk_dl_open(const char *p) { return LoadLibraryA(p); }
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

#define VK_QUEUE_COMPUTE_BIT            0x00000002u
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
#define VK_CMD_POOL_RESET_BIT           0x00000002u
#define VK_CMD_BUF_ONE_TIME_SUBMIT_BIT  0x00000001u
#define VK_PIPELINE_BIND_COMPUTE        1u
#define VK_STAGE_COMPUTE_BIT            0x00000800u
#define VK_STAGE_HOST_BIT               0x00004000u
#define VK_ACCESS_SHADER_READ_BIT       0x00000020u
#define VK_ACCESS_SHADER_WRITE_BIT      0x00000040u
#define VK_ACCESS_HOST_READ_BIT         0x00002000u
#define VK_INCOMPLETE                   5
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

/* ---- Function pointer types ---- */
typedef PFN_vkVoidFunction (VK_CALL *PFN_vkGetInstanceProcAddr)(VkInstance, const char *);
typedef PFN_vkVoidFunction (VK_CALL *PFN_vkGetDeviceProcAddr)(VkDevice, const char *);
typedef VkResult (VK_CALL *PFN_vkEnumerateInstanceExtensionProperties)(const char *, uint32_t *, VkExtensionProperties *);
typedef VkResult (VK_CALL *PFN_vkCreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *);
typedef VkResult (VK_CALL *PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef void (VK_CALL *PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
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
typedef VkResult (VK_CALL *PFN_vkCreateComputePipelines)(VkDevice, VkPipelineCache, uint32_t, const VkComputePipelineCreateInfo *, const void *, VkPipeline *);
typedef void (VK_CALL *PFN_vkDestroyPipeline)(VkDevice, VkPipeline, const void *);
typedef VkResult (VK_CALL *PFN_vkCreateDescriptorPool)(VkDevice, const VkDescriptorPoolCreateInfo *, const void *, VkDescriptorPool *);
typedef void (VK_CALL *PFN_vkDestroyDescriptorPool)(VkDevice, VkDescriptorPool, const void *);
typedef VkResult (VK_CALL *PFN_vkAllocateDescriptorSets)(VkDevice, const VkDescriptorSetAllocateInfo *, VkDescriptorSet *);
typedef void (VK_CALL *PFN_vkUpdateDescriptorSets)(VkDevice, uint32_t, const VkWriteDescriptorSet *, uint32_t, const void *);
typedef VkResult (VK_CALL *PFN_vkCreateCommandPool)(VkDevice, const VkCommandPoolCreateInfo *, const void *, VkCommandPool *);
typedef void (VK_CALL *PFN_vkDestroyCommandPool)(VkDevice, VkCommandPool, const void *);
typedef VkResult (VK_CALL *PFN_vkAllocateCommandBuffers)(VkDevice, const VkCommandBufferAllocateInfo *, VkCommandBuffer *);
typedef void (VK_CALL *PFN_vkFreeCommandBuffers)(VkDevice, VkCommandPool, uint32_t, const VkCommandBuffer *);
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
typedef VkResult (VK_CALL *PFN_vkWaitForFences)(VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t);
typedef VkResult (VK_CALL *PFN_vkGetFenceStatus)(VkDevice, VkFence);
typedef VkResult (VK_CALL *PFN_vkCreateQueryPool)(VkDevice, const VkQueryPoolCreateInfo *, const void *, VkQueryPool *);
typedef void (VK_CALL *PFN_vkDestroyQueryPool)(VkDevice, VkQueryPool, const void *);
typedef VkResult (VK_CALL *PFN_vkGetQueryPoolResults)(VkDevice, VkQueryPool, uint32_t, uint32_t, size_t, void *, VkDeviceSize, VkFlags);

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
static PFN_vkCreateInstance g_vkCreateInstance;
static PFN_vkEnumeratePhysicalDevices g_vkEnumPhysicalDevices;
static PFN_vkGetPhysicalDeviceProperties g_vkGetPhysicalDeviceProperties;
static PFN_vkGetPhysicalDeviceMemoryProperties g_vkGetPhysicalDeviceMemoryProperties;
static PFN_vkGetPhysicalDeviceQueueFamilyProperties g_vkGetPhysicalDeviceQueueFamilyProperties;
static PFN_vkCreateDevice g_vkCreateDevice;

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
    if (r != VK_SUCCESS) {
        app.apiVersion = VK_MAKE_API_VERSION(0, 1, 0, 0);
        r = g_vkCreateInstance(&ici, NULL, &g_vk_inst);
    }
    if (r != VK_SUCCESS || !g_vk_inst) { gvk_set_res("vkCreateInstance", r); return; }

    g_vkEnumPhysicalDevices = (PFN_vkEnumeratePhysicalDevices)g_vkGetInstanceProcAddr(g_vk_inst, "vkEnumeratePhysicalDevices");
    g_vkGetPhysicalDeviceProperties = (PFN_vkGetPhysicalDeviceProperties)g_vkGetInstanceProcAddr(g_vk_inst, "vkGetPhysicalDeviceProperties");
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
typedef struct VkCtxObj VkCtxObj;
typedef struct VkBufObj {
    VkCtxObj *ctx;
    VkBuffer buf;
    VkDeviceMemory mem;
    uint64_t size;
    void *mapped;
    int is_coherent;
} VkBufObj;

typedef struct VkPipeObj {
    VkCtxObj *ctx;
    VkShaderModule mod;
    VkDescriptorSetLayout dsl[3];
    VkPipelineLayout layout;
    VkPipeline pipe;
    uint32_t num_ro, num_rw, num_ubo;
    uint32_t ubo_size;
} VkPipeObj;

typedef struct VkPassObj {
    VkCtxObj *ctx;
    VkCommandBuffer cmd;
    VkFence fence;
    VkDescriptorPool dpool;
    VkQueryPool qpool;
    int has_ts;
    int submitted;
    int ndisp;
    double host_t0;
    VkBufObj *ubo_buf;
    uint64_t ubo_off;
    uint64_t ubo_cap;
} VkPassObj;

struct VkCtxObj {
    int dev_idx;
    int tier;
    uint32_t qfam;
    uint32_t ts_bits;
    float ts_period;
    uint64_t min_ubo_align;
    VkDevice dev;
    VkQueue queue;
    VkCommandPool cpool;
    VkPhysicalDeviceMemoryProperties mprops;
    /* Reusable staging buffer (bounded 64 MiB cap) for Discrete transfers. */
    VkBufObj *stage;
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
    PFN_vkCreateComputePipelines CreateComputePipelines;
    PFN_vkDestroyPipeline DestroyPipeline;
    PFN_vkCreateDescriptorPool CreateDescriptorPool;
    PFN_vkDestroyDescriptorPool DestroyDescriptorPool;
    PFN_vkAllocateDescriptorSets AllocateDescriptorSets;
    PFN_vkUpdateDescriptorSets UpdateDescriptorSets;
    PFN_vkCreateCommandPool CreateCommandPool;
    PFN_vkDestroyCommandPool DestroyCommandPool;
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers;
    PFN_vkFreeCommandBuffers FreeCommandBuffers;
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
    PFN_vkWaitForFences WaitForFences;
    PFN_vkGetFenceStatus GetFenceStatus;
    PFN_vkCreateQueryPool CreateQueryPool;
    PFN_vkDestroyQueryPool DestroyQueryPool;
    PFN_vkGetQueryPoolResults GetQueryPoolResults;
};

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
    LOAD_DEV(c, CreateComputePipelines);
    LOAD_DEV(c, DestroyPipeline);
    LOAD_DEV(c, CreateDescriptorPool);
    LOAD_DEV(c, DestroyDescriptorPool);
    LOAD_DEV(c, AllocateDescriptorSets);
    LOAD_DEV(c, UpdateDescriptorSets);
    LOAD_DEV(c, CreateCommandPool);
    LOAD_DEV(c, DestroyCommandPool);
    LOAD_DEV(c, AllocateCommandBuffers);
    LOAD_DEV(c, FreeCommandBuffers);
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
    LOAD_DEV(c, WaitForFences);
    LOAD_DEV(c, GetFenceStatus);
    LOAD_DEV(c, CreateQueryPool);
    LOAD_DEV(c, DestroyQueryPool);
    LOAD_DEV(c, GetQueryPoolResults);
    return 1;
}

static VkBufObj *gvk_alloc_buf_ex(VkCtxObj *c, uint64_t nbytes, VkFlags usage,
                                  uint32_t req_flags, uint32_t pref_flags, int want_map) {
    if (!c) return NULL;
    if (nbytes < 4) nbytes = 4;
    VkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = VK_STYPE_BUFFER_CREATE_INFO;
    bci.size = nbytes;
    bci.usage = usage;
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
    o->mapped = mapped;
    o->is_coherent = (c->mprops.memoryTypes[mt].propertyFlags & VK_MEM_HOST_COHERENT_BIT) != 0;
    return o;
}

static void gvk_free_buf(VkBufObj *o) {
    if (!o) return;
    VkCtxObj *c = o->ctx;
    if (c && c->dev) {
        if (o->mapped) c->UnmapMemory(c->dev, o->mem);
        if (o->buf) c->DestroyBuffer(c->dev, o->buf, NULL);
        if (o->mem) c->FreeMemory(c->dev, o->mem, NULL);
    }
    free(o);
}

#define GVK_MAX_STAGE (64ULL << 20)

static VkBufObj *gvk_ensure_stage(VkCtxObj *c, uint64_t need) {
    if (need > GVK_MAX_STAGE) need = GVK_MAX_STAGE;
    if (c->stage && c->stage->size >= need) return c->stage;
    uint64_t cap = need < (1ULL << 20) ? (1ULL << 20) : need;
    if (c->stage) { gvk_free_buf(c->stage); c->stage = NULL; }
    VkBufObj *nb = gvk_alloc_buf_ex(c, cap, VK_BUF_TRANSFER_SRC_BIT | VK_BUF_TRANSFER_DST_BIT,
                                    VK_MEM_HOST_VISIBLE_BIT | VK_MEM_HOST_COHERENT_BIT,
                                    VK_MEM_HOST_CACHED_BIT, 1);
    if (!nb) return NULL;
    c->stage = nb;
    return nb;
}

static int gvk_run_oneshot(VkCtxObj *c, VkCommandBuffer cmd) {
    VkResult r = c->EndCommandBuffer(cmd);
    if (r != VK_SUCCESS) { gvk_set_res("vkEndCommandBuffer", r); return -1; }
    VkFenceCreateInfo fci; memset(&fci, 0, sizeof(fci)); fci.sType = VK_STYPE_FENCE_CREATE_INFO;
    VkFence f = 0;
    r = c->CreateFence(c->dev, &fci, NULL, &f);
    if (r != VK_SUCCESS) { gvk_set_res("vkCreateFence", r); return -1; }
    VkSubmitInfo si; memset(&si, 0, sizeof(si)); si.sType = VK_STYPE_SUBMIT_INFO;
    si.commandBufferCount = 1; si.pCommandBuffers = &cmd;
    r = c->QueueSubmit(c->queue, 1, &si, f);
    if (r == VK_SUCCESS) r = c->WaitForFences(c->dev, 1, &f, 1, ~0ULL);
    c->DestroyFence(c->dev, f, NULL);
    if (r != VK_SUCCESS) { gvk_set_res("vkQueueSubmit/Wait", r); return -1; }
    return 0;
}

static VkCommandBuffer gvk_begin_oneshot(VkCtxObj *c) {
    VkCommandBufferAllocateInfo ai; memset(&ai, 0, sizeof(ai));
    ai.sType = VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = c->cpool;
    ai.commandBufferCount = 1;
    VkCommandBuffer cmd = NULL;
    if (c->AllocateCommandBuffers(c->dev, &ai, &cmd) != VK_SUCCESS) return NULL;
    VkCommandBufferBeginInfo bi; memset(&bi, 0, sizeof(bi));
    bi.sType = VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_CMD_BUF_ONE_TIME_SUBMIT_BIT;
    if (c->BeginCommandBuffer(cmd, &bi) != VK_SUCCESS) {
        c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        return NULL;
    }
    return cmd;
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
    int qfam = -1;
    for (uint32_t i = 0; i < qcnt; i++) {
        if (qps[i].queueFlags & VK_QUEUE_COMPUTE_BIT) {
            /* Prefer dedicated compute queue if present, otherwise first compute-capable. */
            if (!(qps[i].queueFlags & 1u)) { qfam = (int)i; break; }
            if (qfam < 0) qfam = (int)i;
        }
    }
    if (qfam < 0) { gvk_set_err("no compute queue family"); return 0; }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci; memset(&qci, 0, sizeof(qci));
    qci.sType = VK_STYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = (uint32_t)qfam;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;

    VkDeviceCreateInfo dci; memset(&dci, 0, sizeof(dci));
    dci.sType = VK_STYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;

    VkDevice dev = NULL;
    VkResult r = g_vkCreateDevice(pdev, &dci, NULL, &dev);
    if (r != VK_SUCCESS || !dev) { gvk_set_res("vkCreateDevice", r); return 0; }

    VkCtxObj *c = (VkCtxObj *)calloc(1, sizeof(VkCtxObj));
    if (!c) {
        PFN_vkDestroyDevice dd = (PFN_vkDestroyDevice)g_vkGetDeviceProcAddr(dev, "vkDestroyDevice");
        if (dd) dd(dev, NULL);
        return 0;
    }
    c->dev_idx = dev_idx;
    c->tier = g_vk_tier[dev_idx];
    c->qfam = (uint32_t)qfam;
    c->ts_bits = qps[qfam].timestampValidBits;
    c->ts_period = g_vk_props[dev_idx].limits.timestampPeriod;
    c->min_ubo_align = g_vk_props[dev_idx].limits.minUniformBufferOffsetAlignment;
    if (c->min_ubo_align < 16) c->min_ubo_align = 16;
    c->dev = dev;
    c->mprops = g_vk_mprops[dev_idx];
    if (!gvk_load_dev_fns(c)) {
        PFN_vkDestroyDevice dd = (PFN_vkDestroyDevice)g_vkGetDeviceProcAddr(dev, "vkDestroyDevice");
        if (dd) dd(dev, NULL);
        free(c);
        return 0;
    }
    c->GetDeviceQueue(c->dev, c->qfam, 0, &c->queue);

    VkCommandPoolCreateInfo cpci; memset(&cpci, 0, sizeof(cpci));
    cpci.sType = VK_STYPE_COMMAND_POOL_CREATE_INFO;
    cpci.flags = VK_CMD_POOL_RESET_BIT;
    cpci.queueFamilyIndex = c->qfam;
    r = c->CreateCommandPool(c->dev, &cpci, NULL, &c->cpool);
    if (r != VK_SUCCESS) { c->DestroyDevice(c->dev, NULL); free(c); gvk_set_res("vkCreateCommandPool", r); return 0; }
    return (uint64_t)(uintptr_t)c;
}

void goose_vk_ctx_close(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c) return;
    if (c->dev) {
        c->DeviceWaitIdle(c->dev);
        if (c->stage) { gvk_free_buf(c->stage); c->stage = NULL; }
        if (c->cpool) c->DestroyCommandPool(c->dev, c->cpool, NULL);
        c->DestroyDevice(c->dev, NULL);
    }
    free(c);
}

int32_t goose_vk_ctx_memory_tier(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    return c ? c->tier : 0;
}

int32_t goose_vk_ctx_sync(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c || !c->queue) return -1;
    VkResult r = c->QueueWaitIdle(c->queue);
    if (r != VK_SUCCESS) { gvk_set_res("vkQueueWaitIdle", r); return -1; }
    return 0;
}

uint64_t goose_vk_alloc(uint64_t ctx_h, int64_t nbytes, int32_t shared) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c || nbytes < 0) return 0;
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
    VkBufObj *b = gvk_alloc_buf_ex(c, (uint64_t)(nbytes > 0 ? nbytes : 4), usage, req, pref, want_map);
    if (!b && want_map) {
        b = gvk_alloc_buf_ex(c, (uint64_t)(nbytes > 0 ? nbytes : 4), usage, VK_MEM_DEVICE_LOCAL_BIT, 0, 0);
    }
    return (uint64_t)(uintptr_t)b;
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
        uint32_t *p = (uint32_t *)b->mapped;
        for (int64_t i = 0; i < count; i++) p[i] = val;
        return goose_vk_host_flush(buf_h);
    }
    VkCommandBuffer cmd = gvk_begin_oneshot(c);
    if (!cmd) return -1;
    c->CmdFillBuffer(cmd, b->buf, 0, nbytes, val);
    int rc = gvk_run_oneshot(c, cmd);
    c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
    return rc;
}

int32_t goose_vk_upload_bytes(uint64_t ctx_h, uint64_t buf_h, int64_t off, gvk_sl_cu8 src) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    VkBufObj *b = (VkBufObj *)(uintptr_t)buf_h;
    if (!c || !b || b->ctx != c || off < 0 || src.len < 0) return -1;
    if (src.len == 0) return 0;
    if (!src.data) return -1;
    if ((uint64_t)off > b->size || (uint64_t)src.len > b->size - (uint64_t)off) return -1;
    if (b->mapped) {
        memcpy((uint8_t *)b->mapped + off, src.data, (size_t)src.len);
        return goose_vk_host_flush(buf_h);
    }
    uint64_t total = (uint64_t)src.len;
    VkBufObj *st = gvk_ensure_stage(c, total);
    if (!st) return -1;
    uint64_t done = 0;
    while (done < total) {
        uint64_t chunk = total - done;
        if (chunk > st->size) chunk = st->size;
        memcpy(st->mapped, src.data + done, (size_t)chunk);
        VkCommandBuffer cmd = gvk_begin_oneshot(c);
        if (!cmd) return -1;
        VkBufferCopy reg = { 0, (uint64_t)off + done, chunk };
        c->CmdCopyBuffer(cmd, st->buf, b->buf, 1, &reg);
        int rc = gvk_run_oneshot(c, cmd);
        c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        if (rc != 0) return rc;
        done += chunk;
    }
    return 0;
}

static int32_t gvk_download_raw(VkCtxObj *c, VkBufObj *b, int64_t off, void *dst, uint64_t nbytes) {
    if (!c || !b || b->ctx != c || off < 0) return -1;
    if (nbytes == 0) return 0;
    if (!dst) return -1;
    if ((uint64_t)off > b->size || nbytes > b->size - (uint64_t)off) return -1;
    if (b->mapped) {
        if (goose_vk_host_invalidate((uint64_t)(uintptr_t)b) != 0) return -1;
        memcpy(dst, (const uint8_t *)b->mapped + off, (size_t)nbytes);
        return 0;
    }
    VkBufObj *st = gvk_ensure_stage(c, nbytes);
    if (!st) return -1;
    uint64_t done = 0;
    while (done < nbytes) {
        uint64_t chunk = nbytes - done;
        if (chunk > st->size) chunk = st->size;
        VkCommandBuffer cmd = gvk_begin_oneshot(c);
        if (!cmd) return -1;
        VkBufferCopy reg = { (uint64_t)off + done, 0, chunk };
        c->CmdCopyBuffer(cmd, b->buf, st->buf, 1, &reg);
        int rc = gvk_run_oneshot(c, cmd);
        c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        if (rc != 0) return rc;
        memcpy((uint8_t *)dst + done, st->mapped, (size_t)chunk);
        done += chunk;
    }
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
        if (goose_vk_host_invalidate(buf_h) != 0) return -1;
        gs_bld_append(out, b->mapped, nbytes);
        return 0;
    }
    uint64_t total = (uint64_t)nbytes;
    VkBufObj *st = gvk_ensure_stage(c, total);
    if (!st) return -1;
    uint64_t done = 0;
    while (done < total) {
        uint64_t chunk = total - done;
        if (chunk > st->size) chunk = st->size;
        VkCommandBuffer cmd = gvk_begin_oneshot(c);
        if (!cmd) return -1;
        VkBufferCopy reg = { done, 0, chunk };
        c->CmdCopyBuffer(cmd, b->buf, st->buf, 1, &reg);
        int rc = gvk_run_oneshot(c, cmd);
        c->FreeCommandBuffers(c->dev, c->cpool, 1, &cmd);
        if (rc != 0) return rc;
        gs_bld_append(out, st->mapped, (int64_t)chunk);
        done += chunk;
    }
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
    p->num_ro = h.num_storage_buffers_ro;
    p->num_rw = h.num_storage_buffers_rw;
    p->num_ubo = h.num_uniform_buffers;
    p->ubo_size = ubo_sz;

    /* Create Set 0 (RO SSBOs), Set 1 (RW SSBOs), Set 2 (UBO). Empty sets are legal in Vulkan 1.0+. */
    uint32_t counts[3] = { p->num_ro, p->num_rw, p->num_ubo };
    uint32_t types[3]  = { VK_DESC_STORAGE_BUFFER, VK_DESC_STORAGE_BUFFER, VK_DESC_UNIFORM_BUFFER };
    for (int s = 0; s < 3; s++) {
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
    r = c->CreateComputePipelines(c->dev, 0, 1, &cpci, NULL, &p->pipe);
    if (r != VK_SUCCESS) { gvk_set_res("vkCreateComputePipelines", r); goose_vk_pipe_destroy((uint64_t)(uintptr_t)p); return 0; }
    return (uint64_t)(uintptr_t)p;
}

void goose_vk_pipe_destroy(uint64_t pipe_h) {
    VkPipeObj *p = (VkPipeObj *)(uintptr_t)pipe_h;
    if (!p) return;
    VkCtxObj *c = p->ctx;
    if (c && c->dev) {
        if (p->pipe) c->DestroyPipeline(c->dev, p->pipe, NULL);
        if (p->layout) c->DestroyPipelineLayout(c->dev, p->layout, NULL);
        for (int s = 0; s < 3; s++) if (p->dsl[s]) c->DestroyDescriptorSetLayout(c->dev, p->dsl[s], NULL);
        if (p->mod) c->DestroyShaderModule(c->dev, p->mod, NULL);
    }
    free(p);
}

/* ---- Compute pass (begin / dispatch / non-blocking submit / poll / await) ---- */
static void gvk_pass_cleanup(VkPassObj *p) {
    if (!p) return;
    VkCtxObj *c = p->ctx;
    if (c && c->dev) {
        if (p->fence) c->DestroyFence(c->dev, p->fence, NULL);
        if (p->qpool) c->DestroyQueryPool(c->dev, p->qpool, NULL);
        if (p->dpool) c->DestroyDescriptorPool(c->dev, p->dpool, NULL);
        if (p->cmd) c->FreeCommandBuffers(c->dev, c->cpool, 1, &p->cmd);
        if (p->ubo_buf) gvk_free_buf(p->ubo_buf);
    }
    free(p);
}

uint64_t goose_vk_pass_begin(uint64_t ctx_h) {
    VkCtxObj *c = (VkCtxObj *)(uintptr_t)ctx_h;
    if (!c) return 0;
    VkPassObj *p = (VkPassObj *)calloc(1, sizeof(VkPassObj));
    if (!p) return 0;
    p->ctx = c;

    VkCommandBufferAllocateInfo ai; memset(&ai, 0, sizeof(ai));
    ai.sType = VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    ai.commandPool = c->cpool;
    ai.commandBufferCount = 1;
    if (c->AllocateCommandBuffers(c->dev, &ai, &p->cmd) != VK_SUCCESS) { gvk_pass_cleanup(p); return 0; }

    VkFenceCreateInfo fci; memset(&fci, 0, sizeof(fci)); fci.sType = VK_STYPE_FENCE_CREATE_INFO;
    if (c->CreateFence(c->dev, &fci, NULL, &p->fence) != VK_SUCCESS) { gvk_pass_cleanup(p); return 0; }

    VkDescriptorPoolSize psizes[2] = {
        { VK_DESC_STORAGE_BUFFER, 512 },
        { VK_DESC_UNIFORM_BUFFER, 64 }
    };
    VkDescriptorPoolCreateInfo dpci; memset(&dpci, 0, sizeof(dpci));
    dpci.sType = VK_STYPE_DESCRIPTOR_POOL_CREATE_INFO;
    dpci.maxSets = 192;
    dpci.poolSizeCount = 2;
    dpci.pPoolSizes = psizes;
    if (c->CreateDescriptorPool(c->dev, &dpci, NULL, &p->dpool) != VK_SUCCESS) { gvk_pass_cleanup(p); return 0; }

    /* Small host-visible UBO ring for up to 64 dispatches per pass (64 KiB). */
    p->ubo_cap = 65536;
    p->ubo_buf = gvk_alloc_buf_ex(c, p->ubo_cap, VK_BUF_UNIFORM_BUFFER_BIT,
                                  VK_MEM_HOST_VISIBLE_BIT | VK_MEM_HOST_COHERENT_BIT, 0, 1);
    if (!p->ubo_buf) { gvk_pass_cleanup(p); return 0; }

    if (c->ts_bits > 0 && c->ts_period > 0.0f && c->ts_period < 1e6f) {
        VkQueryPoolCreateInfo qci; memset(&qci, 0, sizeof(qci));
        qci.sType = VK_STYPE_QUERY_POOL_CREATE_INFO;
        qci.queryType = VK_QUERY_TYPE_TIMESTAMP;
        qci.queryCount = 2;
        if (c->CreateQueryPool(c->dev, &qci, NULL, &p->qpool) == VK_SUCCESS) p->has_ts = 1;
    }

    VkCommandBufferBeginInfo bi; memset(&bi, 0, sizeof(bi));
    bi.sType = VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_CMD_BUF_ONE_TIME_SUBMIT_BIT;
    if (c->BeginCommandBuffer(p->cmd, &bi) != VK_SUCCESS) { gvk_pass_cleanup(p); return 0; }
    if (p->has_ts) {
        c->CmdResetQueryPool(p->cmd, p->qpool, 0, 2);
        c->CmdWriteTimestamp(p->cmd, VK_STAGE_COMPUTE_BIT, p->qpool, 0);
    }
    return (uint64_t)(uintptr_t)p;
}

int32_t goose_vk_pass_dispatch(uint64_t pass_h, uint64_t pipe_h,
                               uint32_t gx, uint32_t gy, uint32_t gz,
                               gvk_sl_cu64 ro_bufs, gvk_sl_cu64 rw_bufs, gvk_sl_cu32 ubo_u32s) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    VkPipeObj *k = (VkPipeObj *)(uintptr_t)pipe_h;
    if (!p || !k || p->submitted || k->ctx != p->ctx) return -1;
    if (ro_bufs.len < 0 || rw_bufs.len < 0 || ubo_u32s.len < 0 ||
        (uint64_t)ro_bufs.len != (uint64_t)k->num_ro || (uint64_t)rw_bufs.len != (uint64_t)k->num_rw ||
        (ro_bufs.len > 0 && !ro_bufs.data) || (rw_bufs.len > 0 && !rw_bufs.data) ||
        (ubo_u32s.len > 0 && !ubo_u32s.data) || (uint64_t)ubo_u32s.len > p->ubo_cap / 4ULL) {
        snprintf(g_vk_err, sizeof(g_vk_err), "vk dispatch args invalid (ro=%lld rw=%lld ubo=%lld, expected ro=%u rw=%u)",
                 (long long)ro_bufs.len, (long long)rw_bufs.len, (long long)ubo_u32s.len, k->num_ro, k->num_rw);
        return -1;
    }
    VkCtxObj *c = p->ctx;

    if (p->ndisp > 0) {
        VkMemoryBarrier mb; memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
        c->CmdPipelineBarrier(p->cmd, VK_STAGE_COMPUTE_BIT, VK_STAGE_COMPUTE_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
    }

    VkDescriptorSet sets[3] = { 0, 0, 0 };
    VkDescriptorSetAllocateInfo dsai; memset(&dsai, 0, sizeof(dsai));
    dsai.sType = VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    dsai.descriptorPool = p->dpool;
    dsai.descriptorSetCount = 3;
    dsai.pSetLayouts = k->dsl;
    VkResult r = c->AllocateDescriptorSets(c->dev, &dsai, sets);
    if (r != VK_SUCCESS) { gvk_set_res("vkAllocateDescriptorSets", r); return -1; }

    VkDescriptorBufferInfo binfos[65];
    VkWriteDescriptorSet writes[65];
    uint32_t nw = 0;

    for (uint32_t i = 0; i < k->num_ro; i++) {
        VkBufObj *b = (VkBufObj *)(uintptr_t)ro_bufs.data[i];
        if (!b || b->ctx != c) { gvk_set_err("invalid/cross-ctx RO buffer in vk dispatch"); return -1; }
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
        if (!b || b->ctx != c) { gvk_set_err("invalid/cross-ctx RW buffer in vk dispatch"); return -1; }
        binfos[nw].buffer = b->buf; binfos[nw].offset = 0; binfos[nw].range = VK_WHOLE_SIZE;
        memset(&writes[nw], 0, sizeof(writes[nw]));
        writes[nw].sType = VK_STYPE_WRITE_DESCRIPTOR_SET;
        writes[nw].dstSet = sets[1]; writes[nw].dstBinding = i;
        writes[nw].descriptorCount = 1; writes[nw].descriptorType = VK_DESC_STORAGE_BUFFER;
        writes[nw].pBufferInfo = &binfos[nw];
        nw++;
    }
    if (k->num_ubo > 0) {
        uint64_t ubo_bytes = (uint64_t)ubo_u32s.len * 4ULL;
        uint64_t alloc_sz = k->ubo_size > ubo_bytes ? k->ubo_size : ubo_bytes;
        if (alloc_sz < 16) alloc_sz = 16;
        uint64_t align = c->min_ubo_align;
        uint64_t off = (p->ubo_off + align - 1) & ~(align - 1);
        if (off + alloc_sz > p->ubo_cap) { gvk_set_err("vk pass UBO ring overflow"); return -1; }
        memset((uint8_t *)p->ubo_buf->mapped + off, 0, (size_t)alloc_sz);
        if (ubo_bytes > 0) memcpy((uint8_t *)p->ubo_buf->mapped + off, ubo_u32s.data, (size_t)ubo_bytes);
        p->ubo_off = off + alloc_sz;

        binfos[nw].buffer = p->ubo_buf->buf; binfos[nw].offset = off; binfos[nw].range = alloc_sz;
        memset(&writes[nw], 0, sizeof(writes[nw]));
        writes[nw].sType = VK_STYPE_WRITE_DESCRIPTOR_SET;
        writes[nw].dstSet = sets[2]; writes[nw].dstBinding = 0;
        writes[nw].descriptorCount = 1; writes[nw].descriptorType = VK_DESC_UNIFORM_BUFFER;
        writes[nw].pBufferInfo = &binfos[nw];
        nw++;
    }

    if (nw > 0) c->UpdateDescriptorSets(c->dev, nw, writes, 0, NULL);
    c->CmdBindPipeline(p->cmd, VK_PIPELINE_BIND_COMPUTE, k->pipe);
    c->CmdBindDescriptorSets(p->cmd, VK_PIPELINE_BIND_COMPUTE, k->layout, 0, 3, sets, 0, NULL);
    c->CmdDispatch(p->cmd, gx, gy, gz);
    p->ndisp++;
    return 0;
}

int32_t goose_vk_pass_submit(uint64_t pass_h) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    if (!p || p->submitted) return -1;
    VkCtxObj *c = p->ctx;
    if (p->ndisp > 0) {
        /* Make GPU compute writes visible to subsequent UMA host reads after fence wait (Vulkan 1.1+). */
        VkMemoryBarrier hmb; memset(&hmb, 0, sizeof(hmb));
        hmb.sType = VK_STYPE_MEMORY_BARRIER;
        hmb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        hmb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        c->CmdPipelineBarrier(p->cmd, VK_STAGE_COMPUTE_BIT, VK_STAGE_HOST_BIT, 0, 1, &hmb, 0, NULL, 0, NULL);
    }
    if (p->has_ts) c->CmdWriteTimestamp(p->cmd, VK_STAGE_COMPUTE_BIT, p->qpool, 1);
    VkResult r = c->EndCommandBuffer(p->cmd);
    if (r != VK_SUCCESS) { gvk_set_res("vkEndCommandBuffer", r); return -1; }
    p->host_t0 = vk_now_ms();
    VkSubmitInfo si; memset(&si, 0, sizeof(si));
    si.sType = VK_STYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &p->cmd;
    r = c->QueueSubmit(c->queue, 1, &si, p->fence);
    if (r != VK_SUCCESS) { gvk_set_res("vkQueueSubmit", r); return -1; }
    p->submitted = 1;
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

float goose_vk_pass_await(uint64_t pass_h) {
    VkPassObj *p = (VkPassObj *)(uintptr_t)pass_h;
    if (!p) return 0.0f;
    VkCtxObj *c = p->ctx;
    if (!p->submitted) {
        if (goose_vk_pass_submit(pass_h) != 0) { gvk_pass_cleanup(p); return -1.0f; }
    }
    VkResult r = c->WaitForFences(c->dev, 1, &p->fence, 1, ~0ULL);
    if (r != VK_SUCCESS) {
        gvk_set_res("vkWaitForFences", r);
        gvk_pass_cleanup(p);
        return -1.0f;
    }
    double host_ms = vk_now_ms() - p->host_t0;
    float elapsed = host_ms >= 0.0 ? (float)host_ms : 0.0f;
    if (p->has_ts) {
        uint64_t ts[2] = { 0, 0 };
        if (c->GetQueryPoolResults(c->dev, p->qpool, 0, 2, sizeof(ts), ts, sizeof(uint64_t),
                                   VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT) == VK_SUCCESS &&
            ts[1] >= ts[0]) {
            double gpu_ms = (double)(ts[1] - ts[0]) * (double)c->ts_period * 1e-6;
            if (gpu_ms >= 0.0 && gpu_ms < 600000.0) elapsed = (float)gpu_ms;
        }
    }
    gvk_pass_cleanup(p);
    return elapsed;
}

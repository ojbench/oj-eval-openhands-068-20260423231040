#include "allocator.hpp"
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <algorithm>

// Helper function to find the most significant bit (MSB) position
static inline int fls(std::size_t x) {
    if (x == 0) return -1;
    int position = 0;
    while (x >>= 1) position++;
    return position;
}

// Helper function to find the least significant bit (LSB) set
static inline int ffs(std::uint32_t x) {
    if (x == 0) return -1;
    int position = 0;
    while ((x & 1) == 0) {
        x >>= 1;
        position++;
    }
    return position;
}

TLSFAllocator::TLSFAllocator(std::size_t memoryPoolSize) 
    : memoryPool(nullptr), poolSize(memoryPoolSize) {
    initializeMemoryPool(memoryPoolSize);
}

TLSFAllocator::~TLSFAllocator() {
    if (memoryPool) {
        free(memoryPool);
    }
}

void TLSFAllocator::initializeMemoryPool(std::size_t size) {
    // Allocate memory pool
    memoryPool = malloc(size);
    if (!memoryPool) {
        throw std::bad_alloc();
    }
    
    // Initialize TLSF index
    index.fliBitmap = 0;
    for (int i = 0; i < FLI_SIZE; i++) {
        index.sliBitmaps[i] = 0;
        for (int j = 0; j < SLI_SIZE; j++) {
            index.freeLists[i][j] = nullptr;
        }
    }
    
    // Create initial free block at the start of memory pool
    // The header is stored at the beginning of the block
    TLSFAllocator::FreeBlock* initialBlock = reinterpret_cast<TLSFAllocator::FreeBlock*>(memoryPool);
    initialBlock->data = memoryPool;
    initialBlock->size = size;
    initialBlock->isFree = true;
    initialBlock->prevPhysBlock = nullptr;
    initialBlock->nextPhysBlock = nullptr;
    initialBlock->prevFree = nullptr;
    initialBlock->nextFree = nullptr;
    
    // Insert the initial block into free list
    insertFreeBlock(initialBlock);
}

void TLSFAllocator::mappingFunction(std::size_t size, int& fli, int& sli) {
    if (size < 16) {
        fli = 0;
        sli = 0;
        return;
    }
    
    // FLI = floor(log2(size))
    fli = fls(size);
    
    // Calculate SLI
    // divisions = min(2^fli, 16)
    std::size_t range = (1ULL << fli);
    std::size_t divisions = std::min(range, static_cast<std::size_t>(SLI_SIZE));
    std::size_t slotSize = range / divisions;
    
    if (slotSize > 0) {
        sli = (size - range) / slotSize;
    } else {
        sli = 0;
    }
    
    // Clamp sli to valid range
    if (sli >= SLI_SIZE) sli = SLI_SIZE - 1;
    if (sli < 0) sli = 0;
    
    // Clamp fli to valid range
    if (fli >= FLI_SIZE) fli = FLI_SIZE - 1;
    if (fli < 0) fli = 0;
}

void TLSFAllocator::insertFreeBlock(TLSFAllocator::FreeBlock* block) {
    int fli, sli;
    mappingFunction(block->size, fli, sli);
    
    // Insert at head of the list
    block->nextFree = index.freeLists[fli][sli];
    block->prevFree = nullptr;
    
    if (index.freeLists[fli][sli]) {
        index.freeLists[fli][sli]->prevFree = block;
    }
    
    index.freeLists[fli][sli] = block;
    
    // Update bitmaps
    index.fliBitmap |= (1U << fli);
    index.sliBitmaps[fli] |= (1U << sli);
}

void TLSFAllocator::removeFreeBlock(TLSFAllocator::FreeBlock* block) {
    int fli, sli;
    mappingFunction(block->size, fli, sli);
    
    // Remove from free list
    if (block->prevFree) {
        block->prevFree->nextFree = block->nextFree;
    } else {
        index.freeLists[fli][sli] = block->nextFree;
    }
    
    if (block->nextFree) {
        block->nextFree->prevFree = block->prevFree;
    }
    
    // Update bitmaps if list is now empty
    if (index.freeLists[fli][sli] == nullptr) {
        index.sliBitmaps[fli] &= ~(1U << sli);
        if (index.sliBitmaps[fli] == 0) {
            index.fliBitmap &= ~(1U << fli);
        }
    }
    
    block->prevFree = nullptr;
    block->nextFree = nullptr;
}

TLSFAllocator::FreeBlock* TLSFAllocator::findSuitableBlock(std::size_t size) {
    int fli, sli;
    mappingFunction(size, fli, sli);
    
    // Search in current SLI and higher
    std::uint32_t sliMap = index.sliBitmaps[fli] & (~0U << sli);
    
    if (sliMap == 0) {
        // Search in higher FLI
        std::uint32_t fliMap = index.fliBitmap & (~0U << (fli + 1));
        if (fliMap == 0) {
            return nullptr; // No suitable block found
        }
        
        fli = ffs(fliMap);
        sliMap = index.sliBitmaps[fli];
    }
    
    sli = ffs(sliMap);
    
    return index.freeLists[fli][sli];
}

void TLSFAllocator::splitBlock(TLSFAllocator::FreeBlock* block, std::size_t size) {
    std::size_t remainingSize = block->size - size;
    
    // Only split if remaining size is large enough to hold a FreeBlock
    if (remainingSize < sizeof(TLSFAllocator::FreeBlock)) {
        return;
    }
    
    // Create new block from remaining space
    // The new block header is placed at offset 'size' from the current block
    char* blockAddr = reinterpret_cast<char*>(block);
    TLSFAllocator::FreeBlock* newBlock = reinterpret_cast<TLSFAllocator::FreeBlock*>(blockAddr + size);
    
    newBlock->data = blockAddr + size;
    newBlock->size = remainingSize;
    newBlock->isFree = true;
    newBlock->prevPhysBlock = reinterpret_cast<BlockHeader*>(block);
    newBlock->nextPhysBlock = block->nextPhysBlock;
    newBlock->prevFree = nullptr;
    newBlock->nextFree = nullptr;
    
    // Update original block
    block->size = size;
    block->nextPhysBlock = reinterpret_cast<BlockHeader*>(newBlock);
    
    // Update next physical block's prev pointer
    if (newBlock->nextPhysBlock) {
        newBlock->nextPhysBlock->prevPhysBlock = reinterpret_cast<BlockHeader*>(newBlock);
    }
    
    // Insert new block into free list
    insertFreeBlock(newBlock);
}

void TLSFAllocator::mergeAdjacentFreeBlocks(TLSFAllocator::FreeBlock* block) {
    // Merge with next block if it's free
    if (block->nextPhysBlock && block->nextPhysBlock->isFree) {
        TLSFAllocator::FreeBlock* nextBlock = reinterpret_cast<TLSFAllocator::FreeBlock*>(block->nextPhysBlock);
        
        // Remove next block from free list
        removeFreeBlock(nextBlock);
        
        // Merge
        block->size += nextBlock->size;
        block->nextPhysBlock = nextBlock->nextPhysBlock;
        
        if (block->nextPhysBlock) {
            block->nextPhysBlock->prevPhysBlock = reinterpret_cast<BlockHeader*>(block);
        }
    }
    
    // Merge with previous block if it's free
    if (block->prevPhysBlock && block->prevPhysBlock->isFree) {
        TLSFAllocator::FreeBlock* prevBlock = reinterpret_cast<TLSFAllocator::FreeBlock*>(block->prevPhysBlock);
        
        // Remove current block from free list (it's not in the list yet, so skip this)
        // Remove prev block from free list
        removeFreeBlock(prevBlock);
        
        // Merge
        prevBlock->size += block->size;
        prevBlock->nextPhysBlock = block->nextPhysBlock;
        
        if (prevBlock->nextPhysBlock) {
            prevBlock->nextPhysBlock->prevPhysBlock = reinterpret_cast<BlockHeader*>(prevBlock);
        }
        
        // Use the merged prevBlock as the result
        block = prevBlock;
    }
    
    // Insert the (possibly merged) block into free list
    insertFreeBlock(block);
}

void* TLSFAllocator::allocate(std::size_t size) {
    if (size == 0) return nullptr;
    
    // Add header size and align to minimum block size
    std::size_t totalSize = size + sizeof(BlockHeader);
    totalSize = std::max(totalSize, sizeof(TLSFAllocator::FreeBlock));
    
    // Find suitable block
    TLSFAllocator::FreeBlock* block = findSuitableBlock(totalSize);
    if (!block) {
        return nullptr; // No suitable block found
    }
    
    // Remove block from free list
    removeFreeBlock(block);
    
    // Split block if it's larger than needed
    splitBlock(block, totalSize);
    
    // Mark block as used
    block->isFree = false;
    
    // Return pointer to data area (after the header)
    return reinterpret_cast<char*>(block) + sizeof(BlockHeader);
}

void TLSFAllocator::deallocate(void* ptr) {
    if (!ptr) return;
    
    // Find the block header (it's stored just before the data pointer)
    char* dataPtr = reinterpret_cast<char*>(ptr);
    TLSFAllocator::FreeBlock* block = reinterpret_cast<TLSFAllocator::FreeBlock*>(dataPtr - sizeof(BlockHeader));
    
    // Mark as free
    block->isFree = true;
    
    // Merge with adjacent free blocks
    mergeAdjacentFreeBlocks(block);
}

void* TLSFAllocator::getMemoryPoolStart() const {
    return memoryPool;
}

std::size_t TLSFAllocator::getMemoryPoolSize() const {
    return poolSize;
}

std::size_t TLSFAllocator::getMaxAvailableBlockSize() const {
    std::size_t maxSize = 0;
    
    // Find the largest free block by iterating through all free lists
    for (int fli = FLI_SIZE - 1; fli >= 0; fli--) {
        if ((index.fliBitmap & (1U << fli)) == 0) continue;
        
        for (int sli = SLI_SIZE - 1; sli >= 0; sli--) {
            if ((index.sliBitmaps[fli] & (1U << sli)) == 0) continue;
            
            TLSFAllocator::FreeBlock* block = index.freeLists[fli][sli];
            while (block) {
                // Subtract header size to get usable data size
                std::size_t usableSize = block->size - sizeof(BlockHeader);
                if (usableSize > maxSize) {
                    maxSize = usableSize;
                }
                block = block->nextFree;
            }
        }
    }
    
    return maxSize;
}

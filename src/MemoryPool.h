/*
   RainbowCrack - a general propose implementation of Philippe Oechslin's faster time-memory trade-off technique.

   Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
*/

#ifndef _MEMORYPOOL_H
#define _MEMORYPOOL_H

#include <cstdint>

class CMemoryPool
{
public:
	explicit CMemoryPool(std::uint64_t limit = 0);
	virtual ~CMemoryPool();

private:
	unsigned char* m_pMem;
	std::uint64_t m_nMemSize;

	unsigned int m_nMemMax;

public:
	unsigned char* Allocate(std::uint64_t nFileLen, unsigned int& nAllocatedSize);
};

#endif

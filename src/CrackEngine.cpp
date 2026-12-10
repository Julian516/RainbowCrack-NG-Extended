/*
   RainbowCrack - a general propose implementation of Philippe Oechslin's faster time-memory trade-off technique.

   Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
*/

#ifdef _WIN32
#pragma warning(disable : 4786)
#endif

#include "CrackEngine.h"
#include "Workers.h"
#include <algorithm>
#include <functional>
#include <memory>

#include <time.h>

namespace
{
	struct LookupStats
	{
		bool handledTargets = false;
		std::uint64_t chainWalkStep = 0;
		std::uint64_t falseAlarm = 0;
		std::uint64_t chainWalkStepDueToFalseAlarm = 0;
		std::uint64_t alarmHashes = 0;
	};

	struct FoundPlain
	{
		int    nHashIndex;
		string sPlain;
		string sBinary;
	};
}

CCrackEngine::CCrackEngine(std::uint64_t memoryLimit, int nThreads)
	: m_memoryLimit(memoryLimit), m_nThreads(std::max(1, nThreads))
{
	ResetStatistics();
}

CCrackEngine::~CCrackEngine()
{}

//////////////////////////////////////////////////////////////////////

void CCrackEngine::ResetStatistics()
{
	m_peakLookupWorkers = 0;
	m_alarmHashes = m_tableValidationHashes = 0;
	m_fTotalDiskAccessTime = 0.0f;
	m_fTotalCryptanalysisTime = 0.0f;
	m_nTotalChainWalkStep = 0;
	m_nTotalFalseAlarm = 0;
	m_nTotalChainWalkStepDueToFalseAlarm = 0;
}

int CCrackEngine::BinarySearch(RainbowChain* pChain, int nRainbowChainCount, uint64 nIndex)
{
	int nLow = 0;
	int nHigh = nRainbowChainCount - 1;
	while (nLow <= nHigh)
	{
		int nMid = (nLow + nHigh) / 2;
		if (nIndex == pChain[nMid].nIndexE)
			return nMid;
		else if (nIndex < pChain[nMid].nIndexE)
			nHigh = nMid - 1;
		else
			nLow = nMid + 1;
	}

	return -1;
}

void CCrackEngine::GetChainIndexRangeWithSameEndpoint(RainbowChain* pChain,
	int nRainbowChainCount,
	int nMatchingIndexE,
	int& nMatchingIndexEFrom,
	int& nMatchingIndexETo)
{
	nMatchingIndexEFrom = nMatchingIndexE;
	nMatchingIndexETo = nMatchingIndexE;
	while (nMatchingIndexEFrom > 0)
	{
		if (pChain[nMatchingIndexEFrom - 1].nIndexE == pChain[nMatchingIndexE].nIndexE)
			nMatchingIndexEFrom--;
		else
			break;
	}
	while (nMatchingIndexETo < nRainbowChainCount - 1)
	{
		if (pChain[nMatchingIndexETo + 1].nIndexE == pChain[nMatchingIndexE].nIndexE)
			nMatchingIndexETo++;
		else
			break;
	}
}

// Thread-local: touches no shared state, hands the plaintext back to the caller.
bool CCrackEngine::CheckAlarm(RainbowChain* pChain, int nGuessedPos, unsigned char* pHash,
	string& sPlain, string& sBinary)
{
	CChainWalkContext cwc;
	cwc.SetIndex(pChain->nIndexS);
	int nPos;
	for (nPos = 0; nPos < nGuessedPos; nPos++)
	{
		cwc.IndexToPlain();
		cwc.PlainToHash();
		cwc.HashToIndex(nPos);
	}
	cwc.IndexToPlain();
	cwc.PlainToHash();
	if (cwc.CheckHash(pHash))
	{
		sPlain = cwc.GetPlain();
		sBinary = cwc.GetBinary();
		return true;
	}

	return false;
}

void CCrackEngine::SearchTableChunk(RainbowChain* pChain, int nRainbowChainLen, int nRainbowChainCount, CHashSet& hs)
{
	vector<string> vHash;
	hs.GetLeftHashWithLen(vHash, CChainWalkContext::GetHashLen());
	printf("searching for %zu hash%s...\n", vHash.size(),
		vHash.size() > 1 ? "es" : "");

	// Nothing left for this table: hs is never touched inside the workers, so
	// the snapshot above is the only hash-set access in this function.
	if (vHash.empty())
		return;

	const int nWorkers = m_nWorkers;

	// Shard by hash value rather than by position. The left-hash list shrinks
	// from table to table, but a hash keeps the same worker for the whole run,
	// so its cached walk is still hit later and the result never depends on
	// scheduling.
	vector<vector<int>> vShard(nWorkers);
	int i;
	for (i = 0; i < vHash.size(); i++)
		vShard[std::hash<string>()(vHash[i]) % nWorkers].push_back(i);

	vector<LookupStats>        vStats(nWorkers);
	vector<vector<FoundPlain>> vFound(nWorkers);

	mirage::runWorkers(nWorkers, [&](int nTid) {
		CChainWalkSet& cws = *m_vCws[nTid];
		LookupStats& st = vStats[nTid];
		st.handledTargets = !vShard[nTid].empty();

		for (int nHashIndex : vShard[nTid])
		{
			if (StopSignal() != 0)
				break;

			unsigned char TargetHash[MAX_HASH_LEN];
			int nHashLen;
			if (!ParseHash(vHash[nHashIndex], TargetHash, nHashLen, sizeof(TargetHash)))
			{
				fprintf(stderr, "debug: invalid hash %s\n", vHash[nHashIndex].c_str());
				continue;
			}
			if (nHashLen != CChainWalkContext::GetHashLen())
				fprintf(stderr, "debug: nHashLen mismatch\n");

			// Request ChainWalk
			bool fNewlyGenerated;
			uint64* pStartPosIndexE = cws.RequestWalk(TargetHash,
				nHashLen,
				CChainWalkContext::GetHashRoutineName(),
				CChainWalkContext::GetPlainCharsetName(),
				CChainWalkContext::GetPlainLenMin(),
				CChainWalkContext::GetPlainLenMax(),
				CChainWalkContext::GetRainbowTableIndex(),
				nRainbowChainLen,
				fNewlyGenerated);

			// Walk
			int nPos;
			for (nPos = nRainbowChainLen - 2; nPos >= 0; nPos--)
			{
				// break lands on NEXT_HASH: the walk loop is the last
				// statement before the label.
				if (StopSignal() != 0)
					break;
				if (fNewlyGenerated)
				{
					CChainWalkContext cwc;
					cwc.SetHash(TargetHash);
					cwc.HashToIndex(nPos);
					int j;
					for (j = nPos + 1; j <= nRainbowChainLen - 2; j++)
					{
						cwc.IndexToPlain();
						cwc.PlainToHash();
						cwc.HashToIndex(j);
					}

					pStartPosIndexE[nPos] = cwc.GetIndex();
					st.chainWalkStep += nRainbowChainLen - 2 - nPos;
				}
				uint64 nIndexEOfCurPos = pStartPosIndexE[nPos];

				// Search matching nIndexE
				int nMatchingIndexE = BinarySearch(pChain, nRainbowChainCount, nIndexEOfCurPos);
				if (nMatchingIndexE != -1)
				{
					int nMatchingIndexEFrom, nMatchingIndexETo;
					GetChainIndexRangeWithSameEndpoint(pChain, nRainbowChainCount,
						nMatchingIndexE,
						nMatchingIndexEFrom, nMatchingIndexETo);
					int k;
					for (k = nMatchingIndexEFrom; k <= nMatchingIndexETo; k++)
					{
						st.alarmHashes += nPos + 1;
						FoundPlain f;
						f.nHashIndex = nHashIndex;
						if (CheckAlarm(pChain + k, nPos, TargetHash, f.sPlain, f.sBinary))
						{
							vFound[nTid].push_back(std::move(f));
							cws.DiscardWalk(pStartPosIndexE);
							goto NEXT_HASH;
						}
						else
						{
							st.chainWalkStepDueToFalseAlarm += nPos + 1;
							st.falseAlarm++;
						}
					}
				}
			}
		NEXT_HASH:;
		}
		});

	// Reduce per-worker counters, then apply results serially in input order.
	// Chosen plaintext, print order and statistics stay identical to a
	// single-threaded run.
	const int busy = static_cast<int>(std::count_if(vStats.begin(), vStats.end(),
		[](const LookupStats& st) { return st.handledTargets; }));
	m_peakLookupWorkers = std::max(m_peakLookupWorkers, busy);
	for (const LookupStats& st : vStats)
	{
		m_nTotalChainWalkStep += st.chainWalkStep;
		m_nTotalFalseAlarm += st.falseAlarm;
		m_nTotalChainWalkStepDueToFalseAlarm += st.chainWalkStepDueToFalseAlarm;
		m_alarmHashes += st.alarmHashes;
	}

	vector<FoundPlain> vAll;
	for (vector<FoundPlain>& v : vFound)
		for (FoundPlain& f : v)
			vAll.push_back(std::move(f));

	std::sort(vAll.begin(), vAll.end(),
		[](const FoundPlain& a, const FoundPlain& b) { return a.nHashIndex < b.nHashIndex; });

	for (const FoundPlain& f : vAll)
	{
		printf("plaintext of %s is %s\n", vHash[f.nHashIndex].c_str(), f.sPlain.c_str());
		hs.SetPlain(vHash[f.nHashIndex], f.sPlain, f.sBinary);
	}
}

bool CCrackEngine::SearchRainbowTable(string sPathName, CHashSet& hs)
{
	// FileName
#ifdef _WIN32
	int nIndex = sPathName.find_last_of('\\');
#else
	int nIndex = sPathName.find_last_of('/');
#endif
	string sFileName;
	if (nIndex != -1)
		sFileName = sPathName.substr(nIndex + 1);
	else
		sFileName = sPathName;

	// Info
	printf("%s:\n", sFileName.c_str());

	// Setup
	int nRainbowChainLen, nRainbowChainCount;
	if (!CChainWalkContext::SetupWithPathName(sPathName, nRainbowChainLen, nRainbowChainCount))
		return false;

	// Already finished?
	if (!hs.AnyHashLeftWithLen(CChainWalkContext::GetHashLen()))
	{
		printf("this table contains hashes with length %d only\n", CChainWalkContext::GetHashLen());
		return true;
	}

	// Open
	bool searched = false;
	FILE* file = fopen(sPathName.c_str(), "rb");
	if (file != NULL)
	{
		std::unique_ptr<FILE, decltype(&fclose)> owner(file, fclose);
		// File length check
		uint64 nFileLen = GetFileLen(file);
		if (nRainbowChainCount <= 0 || nFileLen % 16 != 0 ||
			static_cast<uint64>(nRainbowChainCount) != nFileLen / 16)
			printf("file length mismatch\n");
		else
		{
			CMemoryPool mp(m_memoryLimit);
			unsigned int nAllocatedSize;
			RainbowChain* pChain = (RainbowChain*)mp.Allocate(nFileLen, nAllocatedSize);
			if (pChain != NULL && nAllocatedSize >= sizeof(RainbowChain))
			{
				nAllocatedSize = nAllocatedSize / 16 * 16;		// Round to 16-byte boundary

				fseek(file, 0, SEEK_SET);
				bool fVerified = false;
				while (true)	// Chunk read loop
				{
					if (ftell(file) == nFileLen)
						break;

					// Load table chunk
					//printf("reading...\n");
					clock_t t1 = clock();
					unsigned int nDataRead = fread(pChain, 1, nAllocatedSize, file);
					if (nDataRead == 0 || nDataRead % 16 != 0 || ferror(file)) {
						fprintf(stderr, "incomplete table read\n");
						searched = false;
						break;
					}
					clock_t t2 = clock();
					float fTime = 1.0f * (t2 - t1) / CLOCKS_PER_SEC;
					printf("%u bytes read, disk access time: %.2f s\n", nDataRead, fTime);
					m_fTotalDiskAccessTime += fTime;

					int nRainbowChainCountRead = nDataRead / 16;

					// Verify table chunk
					if (!fVerified)
					{
						printf("verifying the file...\n");

						// Chain length test
						int nIndexToVerify = nRainbowChainCountRead / 2;
						CChainWalkContext cwc;
						cwc.SetIndex(pChain[nIndexToVerify].nIndexS);
						int nPos;
						for (nPos = 0; nPos < nRainbowChainLen - 1; nPos++)
						{
							cwc.IndexToPlain();
							cwc.PlainToHash();
							cwc.HashToIndex(nPos);
							++m_tableValidationHashes;
						}
						if (cwc.GetIndex() != pChain[nIndexToVerify].nIndexE)
						{
							printf("rainbow chain length verify fail\n");
							break;
						}

						// Chain sort test
						int i;
						for (i = 0; i < nRainbowChainCountRead - 1; i++)
						{
							if (pChain[i].nIndexE > pChain[i + 1].nIndexE)
								break;
						}
						if (i != nRainbowChainCountRead - 1)
						{
							printf("this file is not sorted\n");
							break;
						}

						fVerified = true;
					}

					// Search table chunk
					t1 = clock();
					SearchTableChunk(pChain, nRainbowChainLen, nRainbowChainCountRead, hs);
					searched = true;
					t2 = clock();
					fTime = 1.0f * (t2 - t1) / CLOCKS_PER_SEC;
					printf("cryptanalysis time: %.2f s\n", fTime);
					m_fTotalCryptanalysisTime += fTime;

					// Already finished?
					if (!hs.AnyHashLeftWithLen(CChainWalkContext::GetHashLen()))
						break;
				}
			}
			else
				printf("memory allocation fail\n");
		}


	}
	else
		printf("can't open file\n");
	return searched;
}

bool CCrackEngine::Run(vector<string> vPathName, CHashSet& hs)
{
	// Reset statistics
	ResetStatistics();

	// Sort vPathName (CChainWalkSet need it)
	int i, j;
	for (i = 0; i < vPathName.size() - 1; i++)
		for (j = 0; j < vPathName.size() - i - 1; j++)
		{
			if (vPathName[j] > vPathName[j + 1])
			{
				string sTemp;
				sTemp = vPathName[j];
				vPathName[j] = vPathName[j + 1];
				vPathName[j + 1] = sTemp;
			}
		}

	// Keep one cache per worker for the lifetime of this batch.
	m_nWorkers = std::max<std::uint64_t>(1, std::min<std::uint64_t>(m_nThreads, hs.GetStatHashTotal()));
	m_vCws.clear();
	for (i = 0; i < m_nWorkers; i++)
		m_vCws.push_back(std::make_unique<CChainWalkSet>());

	// Run
	bool success = true;
	for (i = 0; i < vPathName.size() && hs.AnyhashLeft(); i++)
	{
		if (StopSignal() != 0)
			break;
		if (!SearchRainbowTable(vPathName[i], hs)) success = false;
		printf("\n");
	}
	return success;
}

float CCrackEngine::GetStatTotalDiskAccessTime()
{
	return m_fTotalDiskAccessTime;
}

float CCrackEngine::GetStatTotalCryptanalysisTime()
{
	return m_fTotalCryptanalysisTime;
}

std::uint64_t CCrackEngine::GetStatTotalChainWalkStep()
{
	return m_nTotalChainWalkStep;
}

std::uint64_t CCrackEngine::GetStatTotalFalseAlarm()
{
	return m_nTotalFalseAlarm;
}

std::uint64_t CCrackEngine::GetStatTotalChainWalkStepDueToFalseAlarm()
{
	return m_nTotalChainWalkStepDueToFalseAlarm;
}
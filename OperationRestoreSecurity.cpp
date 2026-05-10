#include "OperationRestoreSecurity.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <fstream>
#include <locale>
#include <codecvt>

ClassFactory<OperationRestoreSecurity> OperationRestoreSecurity::RegisteredFactory(GetCommand());

OperationRestoreSecurity::OperationRestoreSecurity(std::queue<std::wstring>& oArgList, const std::wstring& sCommand) : Operation(oArgList)
{
	// exit if there are not enough arguments to parse
	const std::vector<std::wstring> sSubArgs = ProcessAndCheckArgs(1, oArgList, L"\\0");

	// open the file
	std::wifstream fFile(sSubArgs.at(0).c_str());

	// adapt the stream to read windows unicode files
	(void)fFile.imbue(std::locale(fFile.getloc(), new std::codecvt_utf8<wchar_t,
		0x10ffff, std::consume_header>));

	// read the file line-by-line
	std::wstring sLine;
	while (std::getline(fFile, sLine))
	{
		// parse the file name and descriptor which are separated by '|O:' pattern
		// where 'O:' should remain part of the descriptor
		size_t splitPos = sLine.find(L"|O:");
		if (splitPos == std::wstring::npos)
		{
			wprintf(L"ERROR: Unable to find '|O:' delimiter in line: %s\n", sLine.c_str());
			std::exit(-1);
		}

		// extract filename (before |O:) and descriptor (O: onwards)
		std::wstring fileName = sLine.substr(0, splitPos);
		std::wstring descriptor = sLine.substr(splitPos + 1); // +1 to skip the '|' but keep 'O:'

		// remove any trailing carriage return from the descriptor
		if (!descriptor.empty() && descriptor.back() == L'\r')
		{
			descriptor.pop_back();
		}

		// convert the long string descriptor to its binary equivalent
		PSECURITY_DESCRIPTOR tDesc;
		if (ConvertStringSecurityDescriptorToSecurityDescriptor(descriptor.c_str(),
			SDDL_REVISION_1, &tDesc, nullptr) == 0)
		{
			wprintf(L"ERROR: Unable to parse string security descriptor file for restoration.\n");
			std::exit(-1);
		}

		// update the map
		oImportMap[fileName] = tDesc;
	}

	// cleanup
	fFile.close();

	// flag this as being an ace-level action
	AppliesToSd = true;
	AppliesToDacl = true;
	AppliesToSacl = true;
	AppliesToOwner = true;
	AppliesToGroup = true;
}

bool OperationRestoreSecurity::ProcessSdAction(std::wstring& sFileName, ObjectEntry& tObjectEntry, PSECURITY_DESCRIPTOR& tDescriptor, bool& bDescReplacement)
{
	const auto oSecInfo = oImportMap.find(sFileName);
	if (oSecInfo != oImportMap.end())
	{
		// lookup the string in the map
		if (bDescReplacement) LocalFree(tDescriptor);
		tDescriptor = oSecInfo->second;
		bDescReplacement = true;
	}
	else
	{
		// update the sid in the ace
		InputOutput::AddError(L"Import File Did Not Contain Descriptor");
	}

	// cleanup
	return true;
}

#load nuget:?package=Chocolatey.Cake.Recipe&version=0.32.1

///////////////////////////////////////////////////////////////////////////////
// SCRIPT
///////////////////////////////////////////////////////////////////////////////

// Only the library is packed; the sample client and the test projects are not.
Func<FilePathCollection> getProjectsToPack = () => GetFiles(BuildParameters.SourceDirectoryPath + "/**/VirusTotal.NET.csproj");

///////////////////////////////////////////////////////////////////////////////
// RECIPE SCRIPT
///////////////////////////////////////////////////////////////////////////////

Environment.SetVariableNames();

BuildParameters.SetParameters(context: Context,
                            buildSystem: BuildSystem,
                            sourceDirectoryPath: Context.Environment.WorkingDirectory,
                            testDirectoryPath: Context.Environment.WorkingDirectory,
                            solutionFilePath: "./VirusTotal.NET.sln",
                            solutionDirectoryPath: "./VirusTotal.NET",
                            resharperSettingsFileName: "VirusTotal.NET.sln.DotSettings",
                            title: "VirusTotal.NET",
                            repositoryOwner: "chocolatey",
                            repositoryName: "virustotal.net",
                            productName: "VirusTotal.NET",
                            productDescription: "chocolatey is a product of Chocolatey Software, Inc. - All Rights Reserved.",
                            productCopyright: string.Format("Copyright © 2016 Ian Qvist. Copyright © 2017 - {0} Chocolatey Software, Inc.", DateTime.Now.Year),
                            shouldStrongNameSignDependentAssemblies: true,
                            strongNameDependentAssembliesInputPath: ((FilePath)("./packages/restsharp")).FullPath,
                            shouldRunInspectCode: false,
                            shouldGenerateSolutionVersionCSharpFile: false,
                            treatWarningsAsErrors: false,
                            shouldPublishAwsLambdas: false,
                            shouldRunDotNetPack: true,
                            getProjectsToPack: getProjectsToPack);

ToolSettings.SetToolSettings(context: Context,
                            testCoverageFilter: "+[VirusTotal.NET]* -[*.Tests]* -[*.Tests.Integration]*");

BuildParameters.PrintParameters(Context);

Build.RunDotNet();
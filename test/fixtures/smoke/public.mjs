// The one public address the DoH fixture hands out for fixture names.
export const isPublicAnswer = (data) => data.length === 1 && data[0] === "93.184.216.34";
